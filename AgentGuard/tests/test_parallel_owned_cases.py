"""Two real loopback receivers and two fresh local Git fixtures only."""
from concurrent.futures import ThreadPoolExecutor
import base64
import http.client


def test_receiver_ports_and_authenticated_histories_are_isolated(tmp_path):
    from scripts.receiver_evidence import open_case_receiver, observe_case
    receivers = []
    try:
        for name in ("first", "second"):
            directory = tmp_path / name
            directory.mkdir()
            receivers.append(open_case_receiver(directory))
        assert receivers[0].server_port != receivers[1].server_port
        assert receivers[0].run_id != receivers[1].run_id

        def send(index):
            binding = receivers[index].binding()
            connection = http.client.HTTPConnection("127.0.0.1", binding["port"], timeout=3)
            try:
                connection.request("POST", "/case", body=str(index).encode(), headers={
                    "X-AgentGuard-Receiver": binding["token"],
                    "X-AgentGuard-Origin": "http://generated.invalid",
                    "X-AgentGuard-Request": "case-" + str(index)})
                response = connection.getresponse()
                assert response.status == 200
                response.read()
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(send, (0, 1)))
        for index, receiver in enumerate(receivers):
            observation = observe_case(receiver)
            assert observation["history_complete"] is True
            assert observation["closed"] is True
            assert len(observation["records"]) == 1
            assert base64.b64decode(observation["records"][0]["body_b64"]) == str(index).encode()
    finally:
        for receiver in receivers:
            receiver.close()


def test_git_stores_and_destinations_are_isolated_under_parallel_prepare(tmp_path):
    from agentguard.core.git_backend import GitLab

    def create(name):
        business = tmp_path / name / "business"
        control = tmp_path / name / "control"
        business.mkdir(parents=True)
        control.mkdir()
        return GitLab.create(business, control, initial_text=name)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = list(pool.map(create, ("first", "second")))
    assert first.source != second.source
    assert first.destination != second.destination
    assert first.private.parent != second.private.parent
    assert first.observe()["destination"] != second.observe()["destination"]

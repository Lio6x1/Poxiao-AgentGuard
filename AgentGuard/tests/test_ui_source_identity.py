def test_ui_and_role_profiles_belong_to_the_frozen_source_inventory():
    from scripts.regression import snapshot
    files = snapshot()
    for name in ('judge_ui/catalog.py', 'judge_ui/execution.py',
                 'judge_ui/assets/app.js', 'judge_ui/assets/index.html',
                 'judge_ui/server.py', 'judge_ui/local_runner.py',
                 'agentguard/core/api_model.py', 'judge_ui/chat_http.py'):
        assert name in files
    assert not any('holdout' in name or 'seal' in name for name in files)

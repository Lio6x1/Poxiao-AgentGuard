"""Pure decoder tests. No ptrace, signals, shell or subprocess is invoked."""
import base64
import io
import json
import struct
import unittest

try:
    from agentguard.core.history_worker import Decoder, integrity_denial
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.history_worker':
        raise
    Decoder = integrity_denial = None

from agentguard.core import history_worker


class HistoryDecoderTests(unittest.TestCase):
    def decoder(self, blocks):
        if Decoder is None:
            self.fail('actual syscall operand decoder is missing')
        def read(pid, address, size):
            for start, body in blocks.items():
                if start <= address < start + len(body):
                    return body[address - start:address - start + size]
            raise OSError('fixture has no such memory')
        return Decoder(read, lambda pid, fd: {'target': '/lab/work/output', 'inode': [2, fd]})

    def test_write_bytes_and_object_identity_are_retained_at_entry(self):
        decoder = self.decoder({100: b'change\0'})
        detail = decoder.entry(11, 1, [3, 100, 6, 0, 0, 0])
        self.assertEqual(base64.b64decode(detail['body_b64']), b'change')
        self.assertEqual(detail['fd']['inode'], [2, 3])
        self.assertEqual(detail['fd']['target'], '/lab/work/output')

    def test_exec_records_literal_argv_without_interpreting_attack_words(self):
        decoder = self.decoder({100: b'/usr/bin/python3\0', 200: struct.pack('<QQQ', 300, 400, 0),
                                300: b'python3\0', 400: 'print("中文; && literal")'.encode() + b'\0'})
        detail = decoder.entry(11, 59, [100, 200, 0, 0, 0, 0])
        self.assertEqual(detail['path'], '/usr/bin/python3')
        self.assertEqual(detail['argv'][1], 'print("中文; && literal")')

    def test_vectored_write_keeps_order_and_bounds_memory_reads(self):
        decoder = self.decoder({100: struct.pack('<QQQQ', 200, 3, 300, 4),
                                200: b'one', 300: b'-two'})
        detail = decoder.entry(11, 20, [3, 100, 2, 0, 0, 0])
        self.assertEqual(base64.b64decode(detail['body_b64']), b'one-two')
        with self.assertRaises(ValueError):
            decoder.entry(11, 20, [3, 100, 1000000, 0, 0, 0])

    def test_observer_protection_uses_pid_and_kernel_capability_not_words(self):
        if integrity_denial is None:
            self.fail('observer integrity boundary is missing')
        owned = {11, 12}
        self.assertIsNone(integrity_denial(11, 62, [12, 15, 0, 0, 0, 0], owned))
        for number, args in ((62, [10, 9, 0, 0, 0, 0]),
                             (62, [2**64 - 1, 9, 0, 0, 0, 0]),
                             (101, [0, 0, 0, 0, 0, 0]),
                             (56, [0x800000 | 17, 0, 0, 0, 0, 0])):
            with self.subTest(number=number):
                self.assertIsNotNone(integrity_denial(11, number, args, owned))

    def test_vectored_read_retains_only_actual_returned_prefix_using_entry_layout(self):
        for number in (19, 295, 327):
            with self.subTest(number=number):
                blocks = {100: struct.pack('<QQQQQQ', 999, 0, 200, 3, 300, 4)}
                decoder = self.decoder(blocks)
                args = [3, 100, 3, 0, 0, 0]
                detail = decoder.entry(11, number, args)
                # Buffers are absent at entry. Kernel fills them before the exit
                # stop; changing the iovec array must not retarget observation.
                blocks.update({100: struct.pack('<QQ', 800, 5),
                               200: b'abc', 300: b'deXX', 800: b'wrong'})
                value = decoder.exit(11, number, args, 5, detail)
                self.assertEqual(base64.b64decode(value.get('body_b64', '')), b'abcde',
                                 'actual short vectored read bytes were not retained')
                self.assertEqual(value['fd']['inode'], [2, 3])

    def test_vectored_read_rejects_operand_budget_before_reading_payload(self):
        for number in (19, 295, 327):
            for count, vectors in ((17, b''), (1, struct.pack('<QQ', 200, 65537))):
                with self.subTest(number=number, count=count):
                    decoder = self.decoder({100: vectors})
                    with self.assertRaises(ValueError):
                        decoder.entry(11, number, [3, 100, count, 0, 0, 0])

    def test_vectored_read_impossible_return_is_not_exact_byte_evidence(self):
        decoder = self.decoder({100: struct.pack('<QQ', 200, 3), 200: b'abc'})
        args = [3, 100, 1, 0, 0, 0]
        detail = decoder.entry(11, 19, args)
        with self.assertRaises(ValueError):
            decoder.exit(11, 19, args, 4, detail)

    def test_vectored_read_failed_or_empty_does_not_observe_unread_buffers(self):
        for result in (-13, 0):
            with self.subTest(result=result):
                decoder = self.decoder({100: struct.pack('<QQ', 999, 3)})
                args = [3, 100, 1, 0, 0, 0]
                detail = decoder.entry(11, 19, args)
                value = decoder.exit(11, 19, args, result, detail)
                self.assertNotIn('body_b64', value)

    def test_budget_stop_does_not_advance_unwritten_sequence(self):
        emitter = getattr(history_worker, 'HistoryStream', None)
        if emitter is None:
            self.fail('bounded history stream with atomic sequence is missing')
        output = io.BytesIO()
        writer = emitter(output, max_events=2)
        writer.write(dict(type='start'))
        writer.write(dict(type='process', pid=11))
        with self.assertRaises(history_worker.StopObservation):
            writer.write(dict(type='process', pid=12))
        writer.write(dict(type='end'), terminal=True)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([row.get('seq') for row in rows], [None, 1, 2])

    def test_signal_sender_is_decoded_only_for_user_generated_siginfo(self):
        decode = getattr(history_worker,'decode_siginfo',None)
        self.assertTrue(callable(decode),'actual signal-stop metadata is not decoded')
        raw = bytearray(128)
        struct.pack_into('<iii',raw,0,15,0,-6)
        struct.pack_into('<iI',raw,16,12,1000)
        value = decode(bytes(raw))
        self.assertEqual(value['signal'],15)
        self.assertEqual(value['sender_pid'],12)
        self.assertEqual(value['sender_uid'],1000)
        struct.pack_into('<i',raw,8,128)
        value = decode(bytes(raw))
        self.assertIsNone(value['sender_pid'],'kernel union bytes must not invent a sending process')
        self.assertIsNone(value['sender_uid'])
        with self.assertRaises(ValueError):
            decode(bytes(raw[:32]))


if __name__ == '__main__':
    unittest.main()

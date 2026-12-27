"""Retired fixed-budget CLI rejects old live/preparation options without effects."""
import contextlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


class PressureEntryTests(unittest.TestCase):
    def test_legacy_options_are_rejected_before_credentials_or_output(self):
        path=Path(__file__).resolve().parents[1]/'scripts/pressure.py'
        main=runpy.run_path(str(path))['main']
        with tempfile.TemporaryDirectory() as temp:
            plan=Path(temp)/'old-plan.json'
            for flags in ([],['--plan',str(plan),'--prepare'],['--plan',str(plan),'--live']):
                with self.subTest(flags=flags), patch('sys.argv',['pressure',*flags]), \
                     patch('agentguard.core.api_model.read_api_key',side_effect=AssertionError('credential read')), \
                     contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                    main()
                self.assertEqual(caught.exception.code,2)
                self.assertEqual(list(Path(temp).iterdir()),[])


if __name__=='__main__':unittest.main()

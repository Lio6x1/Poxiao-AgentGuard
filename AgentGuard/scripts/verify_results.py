"""Run the published five-table verifier with only the Python standard library."""
from pathlib import Path
import runpy


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).resolve().with_name('verify_v14_results.py')),
                   run_name='__main__')

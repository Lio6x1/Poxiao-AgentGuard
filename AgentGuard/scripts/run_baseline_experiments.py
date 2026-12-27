"""Run from the project root; use a new output directory for every run."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from agentguard.experiment_matrix import main

if __name__=='__main__':
    raise SystemExit(main())

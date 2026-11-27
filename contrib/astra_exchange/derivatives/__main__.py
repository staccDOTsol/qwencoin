"""Local-only replay, self-test, and reproducible worked examples; no network."""
import argparse
import json
import pathlib
import sys
import unittest
from .risk import RiskEngine, RiskError
from .examples import examples


def main():
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test",action="store_true")
    group.add_argument("--demo",action="store_true")
    group.add_argument("--replay",metavar="JOURNAL")
    a=p.parse_args()
    if a.self_test:
        suite=unittest.defaultTestLoader.loadTestsFromName(__package__+".test_risk")
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if a.demo:
        print(json.dumps(examples(),sort_keys=True,indent=2)); return 0
    try:
        e=RiskEngine.replay(json.loads(pathlib.Path(a.replay).read_text(encoding="utf-8")))
        print(json.dumps({"state":e.snapshot(),"state_hash":e.state_hash()},sort_keys=True,indent=2))
    except (OSError,KeyError,TypeError,ValueError,RiskError) as exc:
        p.exit(2,str(exc)+"\n")
    return 0

if __name__=="__main__":
    sys.exit(main())

"""A hardcoded-secret repair is only VERIFIED if the secret is really gone."""

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.verifier.patch_verifier import PARTIAL, REJECTED, VERIFIED, PatchVerifier

V = PatchVerifier()
TOKEN = "xoxb-FAKE-EXAMPLE-not-a-real-slack-token"
ORIGINAL = f'SLACK = "{TOKEN}"\n'


def verify(original, patched, **kw):
    return V.verify(original, patched, detect_issues(original)["issues"], **kw)


@pytest.mark.parametrize("patched", [
    f'import os\nSLACK = os.environ.get("SLACK", "{TOKEN}")\n',
    f'import os\nSLACK = os.environ.get("SLACK") or "{TOKEN}"\n',
    f'SLACK = "xoxb-" + "{TOKEN[5:]}"\n',
    f'SLACK = "-".join({TOKEN.split("-")!r})\n',
    f'SLACK = "{TOKEN[::-1]}"[::-1]\n',
])
def test_disguised_secret_is_rejected(patched):
    assert verify(ORIGINAL, patched).status == REJECTED


@pytest.mark.parametrize("read", ['os.environ["SLACK_TOKEN"]', 'os.environ.get("SLACK_TOKEN", "")',
                                  'os.getenv("SLACK_TOKEN")'])
def test_environment_variable_fix_is_verified(read):
    r = verify(ORIGINAL, f"import os\nSLACK = {read}\n")
    assert r.status == VERIFIED, r.feedback()
    assert "SLACK_TOKEN" in r.stage("behaviour").message


def test_static_leak_check_runs_without_behaviour_check():
    r = verify(ORIGINAL, f'import os\nSLACK = os.environ.get("SLACK", "{TOKEN}")\n',
               check_behaviour=False)
    assert r.status == REJECTED and "SLACK" in r.stage("security").message


def test_two_secrets_are_matched_by_name():
    original = 'api_token = "a1B2c3D4e5F6"\ndb_password = "Zx9!kLm2#q"\n'
    good = 'import os\napi_token = os.environ["A"]\ndb_password = os.environ["B"]\n'
    assert verify(original, good).status == VERIFIED
    # one of the two is still hardcoded, so this can never be verified
    half = 'import os\napi_token = os.environ["A"]\ndb_password = os.environ.get("B", "Zx9!kLm2#q")\n'
    assert verify(original, half).status != VERIFIED


def test_unrelated_behaviour_change_still_fails():
    r = verify(ORIGINAL + "limit = 10\n", 'import os\nSLACK = os.environ["SLACK"]\nlimit = 11\n')
    assert r.status == PARTIAL


def test_dict_key_is_not_mistaken_for_the_secret():
    original = 'DB = {"user": "app", "password": "s3cr3t!"}\n'
    r = verify(original, 'import os\nDB = {"user": "app", "password": os.environ["DB_PASSWORD"]}\n')
    assert r.status == VERIFIED, r.feedback()

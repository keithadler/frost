"""The CLI driver, called in process.

test_cli.py runs the real executable, which is what proves the entry point and
the exit codes. It cannot see inside: a subprocess contributes nothing to
coverage, so every branch in cli.py was untested by construction. These call
`main()` directly, which is fast and reaches the paths the subprocess tests
exercise only from the outside.

Both layers are worth having. If only these existed, a broken shebang or a
missing console-script entry would pass.
"""

import io
import json
import os
import sys

import pytest
from helpers import EXAMPLES, REPO, needs_coreutils

from frostlang import __version__, cli, console, options, session


@pytest.fixture
def run_cli(capsys):
    """Call main() with arguments; return (status, stdout, stderr)."""
    def go(*args):
        status = cli.main(list(args))
        captured = capsys.readouterr()
        return status, captured.out, captured.err
    return go


@pytest.fixture
def script(tmp_path):
    def make(source, name="s.frost"):
        path = tmp_path / name
        path.write_text(source)
        return str(path)
    return make


def example(name):
    return os.path.join(EXAMPLES, name)


# ---------------------------------------------------------------- version

def test_version_prints_the_package_version(run_cli):
    with pytest.raises(SystemExit) as e:
        run_cli("--version")
    assert e.value.code == 0


def test_the_version_matches_pyproject():
    """Two places to change is one place to forget."""
    with open(os.path.join(REPO, "pyproject.toml")) as fh:
        declared = [l for l in fh if l.startswith("version = ")][0]
    assert __version__ in declared


# ---------------------------------------------------------------- running

def test_running_a_script(run_cli, script):
    assert run_cli(script('put "hi"')) == (0, "hi\n", "")


def test_no_arguments_prints_help(run_cli):
    status, out, _ = run_cli()
    assert status == 2
    assert "usage" in out.lower()


def test_an_unreadable_script(run_cli):
    status, _, err = run_cli("/no/such/file.frost")
    assert status == 2
    assert "cannot read" in err


def test_a_syntax_error_is_reported_with_its_line(run_cli, script):
    status, _, err = run_cli(script('put "a"\nput the frobnitz'))
    assert status == 2
    assert "Syntax error" in err and ":2" in err


def test_a_lex_error_is_reported(run_cli, script):
    status, _, err = run_cli(script('put "unterminated'))
    assert status == 2
    assert "Syntax error" in err


def test_a_runtime_error_shows_the_source_line_and_hint(run_cli, script):
    status, _, err = run_cli(script("put missing thing"))
    assert status == 1
    assert "put missing thing" in err
    assert "hint:" in err


def test_arguments_are_passed_to_the_script(run_cli, script):
    status, out, _ = run_cli(script("put item 2 of the arguments"), "a", "b")
    assert (status, out) == (0, "b\n")


def test_a_script_flag_is_not_taken_by_frost(run_cli, script):
    status, out, _ = run_cli(script("put item 1 of the arguments"), "--explain")
    assert (status, out.strip()) == (0, "--explain")


def test_recursion_is_reported_rather_than_traced(run_cli, script):
    path = script("to loop\n    loop\nend loop\nloop")
    status, _, err = run_cli(path)
    assert status == 1
    assert "nested too deeply" in err


# ------------------------------------------------------------ split_argv

@pytest.mark.parametrize("argv,own,rest", [
    (["s.frost"], ["s.frost"], []),
    (["--check", "s.frost"], ["--check", "s.frost"], []),
    (["s.frost", "--check"], ["s.frost"], ["--check"]),
    (["--policy", "p", "s.frost", "-x"], ["--policy", "p", "s.frost"], ["-x"]),
    (["--policy=p", "s.frost", "-x"], ["--policy=p", "s.frost"], ["-x"]),
    (["--try"], ["--try"], []),
    ([], [], []),
    (["s.frost", "a", "b"], ["s.frost"], ["a", "b"]),
    (["-"], ["-"], []),
])
def test_argv_splits_at_the_script(argv, own, rest):
    assert options.split_argv(argv) == (own, rest)


# ----------------------------------------------------------------- modes

def test_check_reports_the_statement_count(run_cli, script):
    status, out, _ = run_cli("--check", script('put "a"\nput "b"'))
    assert status == 0
    assert "2 top-level statements" in out


def test_ast_dumps_nodes(run_cli, script):
    status, out, _ = run_cli("--ast", script('put "a"'))
    assert (status, "Put(" in out) == (0, True)


def test_trace_shows_each_statement_as_written(run_cli, script):
    """The trace used to print the AST class name, which names frost's
    internals rather than anything the author wrote."""
    status, out, err = run_cli("--trace", script('put "a"\nput "b"'))
    assert (status, out) == (0, "a\nb\n")
    assert err.count("[frost]") == 2
    assert 'put "a"' in err and 'put "b"' in err


def test_explain_prints_a_manifest(run_cli, script):
    status, out, _ = run_cli("--explain", script('run "git" with "status"'))
    assert status == 0
    assert "Runs these programs" in out and "Verdict: clean" in out


def test_explain_exits_one_when_dangerous(run_cli, script):
    status, out, _ = run_cli("--explain", script('run "rm" with "-rf", "/"'))
    assert (status, "Verdict: dangerous" in out) == (1, True)


def test_explain_json_round_trips(run_cli, script):
    status, out, _ = run_cli("--explain", "--json",
                             script('put file "a.txt" into data'))
    data = json.loads(out)
    assert status == 0
    assert data["reads"][0]["path"] == "a.txt"
    assert data["reads"][0]["source"] == 'put file "a.txt" into data'


def test_explain_json_reports_findings(run_cli, script):
    _, out, _ = run_cli("--explain", "--json",
                        script('run "rm" with "-rf", "/tmp/x"'))
    findings = json.loads(out)["findings"]
    assert any(f["severity"] == "danger" for f in findings)


def test_explain_on_an_inert_script(run_cli, script):
    status, out, _ = run_cli("--explain", script('put "hello"'))
    assert status == 0
    assert "nothing observable" in out


# ---------------------------------------------------------------- policy

def test_policy_refuses_and_reports(run_cli, script, tmp_path):
    rules = tmp_path / "p.policy"
    rules.write_text('forbid running "rm"\n')
    status, _, err = run_cli("--policy", str(rules),
                             script('run "rm" with "x"'))
    assert status == 3
    assert "REFUSED" in err


def test_policy_warnings_do_not_block(run_cli, script, tmp_path):
    rules = tmp_path / "p.policy"
    rules.write_text('warn running "curl"\n')
    status, out, err = run_cli("--policy", str(rules),
                               script('put "ran"'))
    assert (status, out) == (0, "ran\n")


def test_a_warning_is_printed_when_the_script_still_runs(run_cli, script,
                                                         tmp_path):
    rules = tmp_path / "p.policy"
    rules.write_text('warn running "echo"\n')
    status, out, err = run_cli("--policy", str(rules),
                               script('try to run "echo" with "x"'))
    assert status == 0
    assert "policy passed with warnings" in err


def test_an_unreadable_policy(run_cli, script):
    status, _, err = run_cli("--policy", "/no/such.policy",
                             script('put "x"'))
    assert (status, "cannot read policy" in err) == (2, True)


def test_a_malformed_policy_rule(run_cli, script, tmp_path):
    rules = tmp_path / "p.policy"
    rules.write_text("forbid the impossible\n")
    status, _, err = run_cli("--policy", str(rules), script('put "x"'))
    assert status == 2
    assert "cannot read" in err


def test_policy_then_check_does_not_run_the_script(run_cli, script, tmp_path,
                                                   ):
    marker = tmp_path / "ran.txt"
    rules = tmp_path / "p.policy"
    rules.write_text('warn running "echo"\n')
    status, out, _ = run_cli("--policy", str(rules), "--check",
                             script(f'put "x" into file "{marker}"'))
    assert status == 0
    assert not marker.exists()


# --------------------------------------------------------------- format

def test_format_prints(run_cli, script):
    status, out, _ = run_cli("--format", script('put   "a"\n'))
    assert (status, out) == (0, 'put "a"\n')


def test_format_write_changes_the_file(run_cli, script):
    path = script('put   "a"\n')
    status, out, _ = run_cli("--format", "--write", path)
    assert status == 0
    assert open(path).read() == 'put "a"\n'
    assert "formatted" in out


def test_format_write_says_when_nothing_changed(run_cli, script):
    status, out, _ = run_cli("--format", "--write", script('put "a"\n'))
    assert "already formatted" in out


def test_format_refuses_a_broken_script(run_cli, script):
    path = script("repeat 3 times\n")
    before = open(path).read()
    status, _, err = run_cli("--format", "--write", path)
    assert status == 2
    assert "refusing to format" in err
    assert open(path).read() == before


# ------------------------------------------------------------------ try

def test_try_mode_reads_from_stdin(run_cli, monkeypatch):
    monkeypatch.setattr(sys, "stdin",
                        io.StringIO("the first word of it\n:quit\n"))
    status, out, _ = run_cli("--try")
    assert status == 0
    assert "10.0.0.1" in out


def test_try_mode_can_load_a_subject(run_cli, monkeypatch, tmp_path):
    subject = tmp_path / "text.txt"
    subject.write_text("alpha beta\n")
    monkeypatch.setattr(sys, "stdin", io.StringIO("the last word of it\n"))
    status, out, _ = run_cli("--try", str(subject))
    assert (status, "beta" in out) == (0, True)


def test_try_mode_with_an_unreadable_subject(run_cli):
    status, _, err = run_cli("--try", "/no/such/text.txt")
    assert (status, "cannot read" in err) == (2, True)


# ---------------------------------------------------- secrets and keystore

cryptography = pytest.importorskip("cryptography", reason="optional extra")

from frostlang.keystore import Keystore


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    """A keystore with one readable secret, unlocked from the environment."""
    monkeypatch.setenv("FROST_PASSPHRASE", "pw")
    path = str(tmp_path / "k.keystore")
    ks = Keystore.create(path)
    ks.add_role("deploy", "pw")
    ks.add_role("other", "pw")
    ks.set_secret("db password", "hunter2", ["deploy"])
    ks.save()
    return path


def test_a_script_reads_a_secret_and_redacts_it(run_cli, script, keystore):
    path = script('put the secret "db password" into pw\nput "using" && pw')
    status, out, err = run_cli("--keystore", keystore, "--role", "deploy",
                               path)
    assert status == 0, err
    assert out.strip() == "using «secret db password»"
    assert "hunter2" not in out


def test_the_wrong_role_is_refused_before_running(run_cli, script, keystore,
                                                  tmp_path):
    marker = tmp_path / "ran.txt"
    path = script(f'put "x" into file "{marker}"\n'
                  'put the secret "db password" into pw')
    status, _, err = run_cli("--keystore", keystore, "--role", "other", path)
    assert status == 3
    assert "may not read it" in err and "allowed: deploy" in err
    assert not marker.exists()


def test_a_secret_missing_from_the_keystore_is_refused(run_cli, script,
                                                       keystore):
    path = script('put the secret "nope" into pw')
    status, _, err = run_cli("--keystore", keystore, "--role", "deploy", path)
    assert (status, "no such secret" in err) == (3, True)


def test_no_role_is_refused(run_cli, script, keystore):
    path = script('put the secret "db password" into pw')
    status, _, err = run_cli("--keystore", keystore, path)
    assert (status, "no role was given" in err) == (3, True)


def test_no_keystore_at_all_is_refused(run_cli, script):
    path = script('put the secret "db password" into pw')
    status, _, err = run_cli(path)
    assert (status, "no keystore is open" in err) == (3, True)


def test_an_unreadable_keystore_file_is_reported(run_cli, script, monkeypatch):
    monkeypatch.setenv("FROST_PASSPHRASE", "pw")
    path = script('put the secret "x" into pw')
    status, _, err = run_cli("--keystore", "/no/such.keystore",
                             "--role", "deploy", path)
    assert (status, "no keystore at" in err) == (2, True)


def test_a_wrong_passphrase_is_reported(run_cli, script, keystore,
                                        monkeypatch):
    monkeypatch.setenv("FROST_PASSPHRASE", "not-the-passphrase")
    path = script('put the secret "db password" into pw')
    status, _, err = run_cli("--keystore", keystore, "--role", "deploy", path)
    assert (status, "wrong passphrase" in err) == (2, True)


def test_a_runtime_secret_name_cannot_be_pre_checked(run_cli, script,
                                                     keystore):
    """It is unknowable before the script runs, so it is allowed to start and
    fails at the line that reads it, the same rule the manifest follows."""
    path = script('put "db" & " password" into name\n'
                  'put the secret name into pw\nput "got" && pw')
    status, out, err = run_cli("--keystore", keystore, "--role", "deploy",
                               path)
    assert status == 0, err
    assert "got «secret db password»" in out


def test_check_does_not_require_the_keystore(run_cli, script):
    """Checking a script must not need the credentials it will use, or it
    stops being usable as a pre-commit hook."""
    path = script('put the secret "db password" into pw')
    status, out, _ = run_cli("--check", path)
    assert (status, "ok" in out) == (0, True)


def test_explain_does_not_require_the_keystore(run_cli, script):
    path = script('put the secret "db password" into pw')
    status, out, _ = run_cli("--explain", path)
    assert status == 0
    assert "db password" in out


def test_the_keystore_subcommand_is_routed(run_cli, tmp_path, monkeypatch):
    monkeypatch.setenv("FROST_PASSPHRASE", "pw")
    path = str(tmp_path / "new.keystore")
    status, out, _ = run_cli("keystore", "init", path, "--role", "deploy")
    assert (status, "created" in out) == (0, True)


def test_find_secret_names_reports_runtime_names(script):
    from frostlang.parser import parse
    tree = parse('put the secret "literal" into a\n'
                 'put "x" into n\nput the secret n into b')
    found = session.find_secret_names(tree)
    assert ("literal", 1) in found
    assert any(name is None for name, _ in found)


# ------------------------------------------ modules, recording, sandboxing

@pytest.fixture
def workspace(tmp_path):
    def write(name, source):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source.lstrip("\n"))
        return str(path)
    write.root = tmp_path
    return write


LIBRARY = 'to shout with w\n    return the uppercase w & "!"\nend shout\n'


def test_a_program_with_modules_runs(run_cli, workspace):
    workspace("lib/text.frost", LIBRARY)
    entry = workspace("entry.frost",
                      'use "lib/text.frost" for the shout\n'
                      'put the shout of "hi"\n')
    assert run_cli(entry) == (0, "HI!\n", "")


def test_an_unresolvable_module_fails_closed(run_cli, workspace):
    entry = workspace("entry.frost", 'use "lib/missing.frost" for the a\n')
    status, out, err = run_cli("--explain", entry)
    assert status == 2
    assert "Verdict" not in out
    assert "no module at" in err


def test_a_module_error_reports_its_hint(run_cli, workspace):
    entry = workspace("entry.frost", 'use "/etc/passwd" for the a\n')
    status, _, err = run_cli(entry)
    assert (status, "absolute" in err) == (2, True)


def test_the_lockfile_round_trips(run_cli, workspace):
    workspace("lib/text.frost", LIBRARY)
    entry = workspace("entry.frost", 'use "lib/text.frost" for the shout\n'
                                     'put the shout of "x"\n')
    status, out, _ = run_cli("--lock", entry)
    assert (status, "wrote" in out) == (0, True)
    assert run_cli("--frozen", entry)[0] == 0


def test_frozen_refuses_drift(run_cli, workspace):
    workspace("lib/text.frost", LIBRARY)
    entry = workspace("entry.frost", 'use "lib/text.frost" for the shout\n'
                                     'put the shout of "x"\n')
    run_cli("--lock", entry)
    workspace("lib/text.frost", LIBRARY + 'to extra\n    put 1\nend extra\n')
    status, _, err = run_cli("--frozen", entry)
    assert (status, "has changed" in err) == (3, True)


def test_a_breached_ceiling_refuses(run_cli, workspace):
    workspace("lib/m.frost", 'to act\n    run "curl"\nend act\n')
    entry = workspace("entry.frost", 'use "lib/m.frost" for the act\nact\n')
    status, _, err = run_cli(entry)
    assert status == 3
    assert "may not run curl" in err


def test_a_ceiling_breach_is_available_as_json(run_cli, workspace):
    workspace("lib/m.frost", 'to act\n    run "curl"\nend act\n')
    entry = workspace("entry.frost", 'use "lib/m.frost" for the act\nact\n')
    status, out, _ = run_cli("--json", entry)
    payload = json.loads(out)
    assert (status, payload["ok"]) == (3, False)


@needs_coreutils
def test_record_then_replay(run_cli, workspace, tmp_path):
    entry = workspace("s.frost", 'run "echo" with "one"\nput it\n')
    recording = str(tmp_path / "run.json")
    status, out, err = run_cli("--record", recording, entry)
    assert (status, out.strip()) == (0, "one"), err
    assert run_cli("--replay", recording, entry) == (0, "one\n", "")


def test_replaying_a_missing_recording(run_cli, workspace):
    entry = workspace("s.frost", 'put "x"\n')
    status, _, err = run_cli("--replay", "/no/such.json", entry)
    assert (status, "cannot read" in err) == (2, True)


def test_replaying_a_malformed_recording(run_cli, workspace, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    entry = workspace("s.frost", 'put "x"\n')
    assert run_cli("--replay", str(bad), entry)[0] == 2


def test_sandbox_without_a_policy(run_cli, workspace):
    entry = workspace("s.frost", 'put "x"\n')
    status, _, err = run_cli("--sandbox", entry)
    assert (status, "needs a policy" in err) == (2, True)


def test_sandbox_with_a_policy_that_declares_nothing(run_cli, workspace):
    workspace("p.policy", 'forbid running "sudo"\n')
    entry = workspace("s.frost", 'put "x"\n')
    status, _, err = run_cli("--policy", str(workspace.root / "p.policy"),
                             "--sandbox", entry)
    assert (status, "declares no sandbox boundary" in err) == (2, True)


def test_policy_hints_reach_the_output(run_cli, workspace):
    workspace("p.policy",
              'forbid running "sudo"   -- the deploy role already has it\n')
    entry = workspace("s.frost", 'run "sudo" with "ls"\n')
    status, _, err = run_cli("--policy", str(workspace.root / "p.policy"),
                             entry)
    assert status == 3
    assert "why: the deploy role already has it" in err


def test_repair_prints_the_repaired_source(run_cli, workspace):
    entry = workspace("s.frost", 'run "ls -la"\n')
    status, out, _ = run_cli("--repair", entry)
    assert (status, out.strip()) == (0, 'run "ls" with "-la"')


def test_repair_write_changes_the_file(run_cli, workspace):
    entry = workspace("s.frost", 'run "ls -la"\n')
    status, out, _ = run_cli("--repair", "--write", entry)
    assert status == 0
    assert open(entry).read().strip() == 'run "ls" with "-la"'


def test_repair_with_nothing_to_do(run_cli, workspace):
    entry = workspace("s.frost", "put the frobnitz\n")
    status, _, err = run_cli("--repair", entry)
    assert (status, "nothing to repair" in err) == (1, True)


def test_repair_as_json(run_cli, workspace):
    entry = workspace("s.frost", 'run "ls -la"\n')
    status, out, _ = run_cli("--repair", "--json", entry)
    payload = json.loads(out)
    assert (status, payload["ok"]) == (0, True)
    assert payload["applied"][0]["confidence"] == "high"


def test_check_as_json_reports_the_verdict(run_cli, workspace):
    entry = workspace("s.frost", 'run "git" with "status"\n')
    status, out, _ = run_cli("--check", "--json", entry)
    payload = json.loads(out)
    assert (status, payload["verdict"]) == (0, "clean")
    assert payload["statements"] == 1


def test_format_works_on_a_file_with_a_broken_import(run_cli, workspace):
    """Layout is lexical; a broken import should still be tidyable."""
    entry = workspace("s.frost", 'use   "lib/missing.frost"   for the a\n')
    status, out, _ = run_cli("--format", entry)
    assert (status, out.strip()) == (0, 'use "lib/missing.frost" for the a')


# ------------------------------------------------- the newer flags, in process
#
# Driven through subprocesses these prove the entry point and measure nothing,
# which is how three modules in a row arrived with the coverage gate failing.

def test_exit_codes_print_a_table(run_cli):
    status, out, _ = run_cli("--exit-codes")
    assert status == 0
    assert "refused" in out and "diverged" in out


def test_exit_codes_as_json(run_cli):
    status, out, _ = run_cli("--exit-codes", "--json")
    assert status == 0
    assert json.loads(out)["exit_codes"][0]["code"] == 0


@pytest.mark.parametrize("shell", ["bash", "zsh"])
def test_completion_is_emitted(run_cli, shell):
    status, out, _ = run_cli("--completion", shell)
    assert status == 0
    assert "--sandbox" in out


def test_a_new_approver_key_prints_its_public_half(run_cli, tmp_path):
    pytest.importorskip("cryptography")
    status, out, _ = run_cli("--new-approver-key", str(tmp_path / "k"))
    assert status == 0
    assert "public key: k" in out
    assert "require an approval signed by" in out


def test_policy_from_writes_a_starter(run_cli, script):
    status, out, _ = run_cli("--policy-from",
                             script('run "git" with "status"\n'))
    assert status == 0
    assert 'require running only "git"' in out


def test_against_an_approval(run_cli, script, tmp_path):
    path = script('run "echo" with "a"\nput it\n')
    run_cli("--approve", path)
    status, out, _ = run_cli("--explain", "--against", path + ".approved", path)
    assert status == 0
    assert "unchanged" in out


def test_against_a_missing_file(run_cli, script):
    status, _, err = run_cli("--explain", "--against", "/no/such", script("put 1"))
    assert status == 2


def test_an_automated_run_refuses_to_approve(run_cli, script):
    status, _, err = run_cli("--automated", "--approve", script("put 1"))
    assert status == 2
    assert "automated run" in err


def test_an_automated_run_refuses_to_ignore_an_approval(run_cli, script):
    status, _, err = run_cli("--automated", "--ignore-approval",
                             script("put 1"))
    assert status == 2


def test_sarif_from_a_syntax_error(run_cli, script):
    status, out, _ = run_cli("--check", "--sarif", script("if 1 is 1\nput 1\nend if"))
    assert status == 2
    assert json.loads(out)["runs"][0]["results"][0]["ruleId"] == "missing-then"


def test_sarif_from_a_manifest(run_cli, script):
    status, out, _ = run_cli("--explain", "--sarif",
                             script('run "curl" with "https://x.example"\n'))
    assert status == 0
    assert json.loads(out)["runs"][0]["tool"]["driver"]["name"] == "frost"


def test_a_trace_goes_where_it_is_told(run_cli, script, tmp_path):
    log = tmp_path / "t.log"
    status, _, _ = run_cli("--trace-to-file", str(log), script('put "x"'))
    assert status == 0
    assert "[frost] run " in log.read_text()


def test_an_unwritable_trace_is_refused(run_cli, script):
    status, _, err = run_cli("--trace-to-file", "/no/such/dir/t.log",
                             script('put "x"'))
    assert status == 2
    assert "cannot write the trace" in err


def test_a_run_id_reaches_the_script(run_cli, script):
    status, out, _ = run_cli("--run-id", "job-7", script("put the run id"))
    assert (status, out.strip()) == (0, "job-7")


def test_a_bad_run_id_is_refused(run_cli, script):
    status, _, err = run_cli("--run-id", "has/slash", script("put 1"))
    assert status == 2
    assert "not allowed" in err


def test_a_script_can_be_approved_and_then_bound(run_cli, script):
    path = script('run "echo" with "a"\nput it\n')
    assert run_cli("--approve", path)[0] == 0
    assert run_cli(path)[0] == 0


def test_a_widened_script_is_refused_without_any_flag(run_cli, script,
                                                      tmp_path):
    path = script('run "echo" with "a"\nput it\n')
    run_cli("--approve", path)
    (tmp_path / "s.frost").write_text(
        'run "echo" with "a"\nput it\nrun "curl" with "https://x.example"\n')
    status, _, err = run_cli(path)
    assert status == 3
    assert "it can now run curl" in err


# --------------------------------------------------- what --check reports
#
# It printed "ok" and stopped. That is true and useless: `rm -rf /` parses.
# The --json form carried the verdict and the human form dropped it, so the
# reading most people get, from the flag most likely to sit in a pre-commit
# hook, was the one that said nothing at all.

DANGEROUS = 'run "rm" with "-rf", "/tmp/whatever"\n'
HARMLESS = 'run "echo" with "hi"\nput it\n'


def test_check_names_the_verdict(tmp_path, capsys):
    path = tmp_path / "d.frost"
    path.write_text(DANGEROUS)
    assert cli.main(["--check", str(path)]) == 0
    out = capsys.readouterr().out
    assert "verdict: dangerous" in out
    assert "Recursive forced delete" in out


def test_check_still_exits_zero_without_strict(tmp_path, capsys):
    """Deliberate. Changing the exit code would turn every existing
    pre-commit hook into a failing one the day frost was upgraded, which is
    how a safety feature gets removed rather than obeyed."""
    path = tmp_path / "d.frost"
    path.write_text(DANGEROUS)
    assert cli.main(["--check", str(path)]) == 0
    assert "--strict" in capsys.readouterr().out


def test_check_strict_exits_one_on_a_dangerous_script(tmp_path, capsys):
    path = tmp_path / "d.frost"
    path.write_text(DANGEROUS)
    assert cli.main(["--check", "--strict", str(path)]) == 1


def test_check_strict_is_quiet_about_a_clean_one(tmp_path, capsys):
    path = tmp_path / "c.frost"
    path.write_text(HARMLESS)
    assert cli.main(["--check", "--strict", str(path)]) == 0
    out = capsys.readouterr().out
    assert "verdict: clean" in out
    assert "DANGER" not in out


def test_check_json_carries_the_verdict_and_honours_strict(tmp_path, capsys):
    path = tmp_path / "d.frost"
    path.write_text(DANGEROUS)
    assert cli.main(["--check", "--json", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "dangerous"
    assert cli.main(["--check", "--json", "--strict", str(path)]) == 1


def test_check_and_explain_agree_about_the_verdict(tmp_path, capsys):
    """--explain has always exited 1 on a dangerous verdict. --check was the
    odd one out, and two answers to one question is worse than either."""
    path = tmp_path / "d.frost"
    path.write_text(DANGEROUS)
    explained = cli.main(["--explain", str(path)])
    checked = cli.main(["--check", "--strict", str(path)])
    assert explained == checked == 1


def test_a_script_that_does_not_parse_is_still_unusable(tmp_path):
    """--strict must not turn a parse failure into a danger verdict. They are
    different problems with different exit codes."""
    path = tmp_path / "bad.frost"
    path.write_text("put ${x} into y\n")
    assert cli.main(["--check", "--strict", str(path)]) == 2


# ------------------------------------------------------------ frost init
#
# A script and the policy that describes it, together. A policy written later
# is written against a script somebody has stopped reading, and the blank file
# is the reason the policy engine went unused: it was the most useful thing
# here and the last thing anyone reached for.

def test_init_writes_a_script_and_a_policy(tmp_path, capsys):
    assert cli.main(["init", str(tmp_path)]) == 0
    assert (tmp_path / "main.frost").exists()
    assert (tmp_path / "frost.policy").exists()
    out = capsys.readouterr().out
    assert "--explain" in out and "--policy" in out


def test_the_starter_script_parses_and_is_clean(tmp_path, capsys):
    cli.main(["init", str(tmp_path)])
    script = str(tmp_path / "main.frost")
    assert cli.main(["--check", "--strict", script]) == 0
    assert "verdict: clean" in capsys.readouterr().out


def test_the_starter_policy_allows_the_starter_script(tmp_path):
    """The pair has to agree on the first run. A generated policy that
    refuses its own script teaches that the policy engine is an obstacle."""
    cli.main(["init", str(tmp_path)])
    assert cli.main(["--check",
                     "--policy", str(tmp_path / "frost.policy"),
                     str(tmp_path / "main.frost")]) == 0


def test_the_starter_script_actually_does_something(tmp_path):
    """`put "hello"` teaches nothing: there is no point reading --explain on
    a script with an empty manifest. The starter runs a program, checks the
    status, handles the failure and cleans up, so the manifest has something
    to say."""
    from frostlang.audit import audit
    from frostlang.parser import parse

    cli.main(["init", str(tmp_path)])
    caps = audit(parse((tmp_path / "main.frost").read_text()))
    assert caps.commands, "the manifest would be empty"
    assert caps.cleanups, "nothing demonstrates ensure"
    assert caps.exit_codes, "nothing demonstrates quit with status"


def test_init_refuses_to_overwrite(tmp_path, capsys):
    """`init` in a directory somebody has worked in is a typo far more often
    than an instruction, and there is no undo for what it would replace."""
    cli.main(["init", str(tmp_path)])
    (tmp_path / "main.frost").write_text('put "mine"\n')
    assert cli.main(["init", str(tmp_path)]) == 2
    assert (tmp_path / "main.frost").read_text() == 'put "mine"\n'
    assert "already exists" in capsys.readouterr().err


def test_init_creates_a_folder_that_is_not_there(tmp_path):
    target = tmp_path / "fresh" / "nested"
    assert cli.main(["init", str(target)]) == 0
    assert (target / "main.frost").exists()


def test_init_rejects_more_than_one_folder(tmp_path, capsys):
    assert cli.main(["init", str(tmp_path), "extra"]) == 2
    assert "usage" in capsys.readouterr().err


# ------------------------------------- finding the policy, and colour, and folders

def test_a_policy_beside_the_script_is_found(tmp_path, capsys):
    """`frost init` wrote a policy next to the script and then made you name
    it on every run. The pair it creates should work as a pair."""
    cli.main(["init", str(tmp_path)])
    (tmp_path / "frost.policy").write_text('forbid running "git"\n')
    assert cli.main(["--check", str(tmp_path / "main.frost")]) == 3
    assert "using" in capsys.readouterr().err


def test_the_found_policy_is_named_out_loud(tmp_path, capsys):
    """A rule that applies without being asked for has to be visible."""
    cli.main(["init", str(tmp_path)])
    cli.main(["--check", str(tmp_path / "main.frost")])
    assert str(tmp_path / "frost.policy") in capsys.readouterr().err


def test_no_policy_opts_out(tmp_path):
    cli.main(["init", str(tmp_path)])
    (tmp_path / "frost.policy").write_text('forbid running "git"\n')
    assert cli.main(["--check", "--no-policy",
                     str(tmp_path / "main.frost")]) == 0


def test_an_explicit_policy_still_wins(tmp_path):
    cli.main(["init", str(tmp_path)])
    (tmp_path / "frost.policy").write_text('forbid running "git"\n')
    permissive = tmp_path / "other.policy"
    permissive.write_text('warn running "git"\n')
    assert cli.main(["--check", "--policy", str(permissive),
                     str(tmp_path / "main.frost")]) == 0


def test_the_search_stops_at_a_project_boundary(tmp_path):
    """A policy from outside the project is somebody else's contract."""
    (tmp_path / "frost.policy").write_text('forbid running "git"\n')
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    cli.main(["init", str(project)])
    (project / "frost.policy").unlink()
    assert session.nearby_policy(str(project / "main.frost")) is None


def test_colour_is_off_when_nothing_is_watching(monkeypatch):
    """SARIF, JSON, pipes and CI logs stay byte for byte what they were."""
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert console.paint("x", "danger", stream=io.StringIO()) == "x"


def test_colour_appears_when_asked_for(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    painted = console.paint("x", "danger", stream=io.StringIO())
    assert painted != "x" and painted.endswith("\033[0m")


def test_no_color_beats_force_color(monkeypatch):
    """People who set NO_COLOR mean it."""
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    assert console.paint("x", "danger", stream=io.StringIO()) == "x"


def test_an_unknown_colour_name_changes_nothing(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert console.paint("x", "chartreuse", stream=io.StringIO()) == "x"


def test_a_folder_is_reviewed_script_by_script(tmp_path, capsys):
    (tmp_path / "a.frost").write_text('run "echo" with "a"\n')
    (tmp_path / "b.frost").write_text('run "echo" with "b"\n')
    assert cli.main(["--check", "--no-policy", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "a.frost" in out and "b.frost" in out


def test_the_worst_exit_code_wins_over_a_folder(tmp_path):
    """One dangerous script fails the folder the way it would fail alone."""
    (tmp_path / "fine.frost").write_text('run "echo" with "a"\n')
    (tmp_path / "bad.frost").write_text('run "rm" with "-rf", "/tmp/x"\n')
    assert cli.main(["--check", "--strict", "--no-policy", str(tmp_path)]) == 1


def test_running_a_folder_is_refused(tmp_path, capsys):
    """Guessing which script was meant is worse than refusing."""
    (tmp_path / "a.frost").write_text('run "echo" with "a"\n')
    assert cli.main([str(tmp_path)]) == 2
    assert "is a folder" in capsys.readouterr().err


def test_an_empty_folder_says_so(tmp_path, capsys):
    assert cli.main(["--check", str(tmp_path)]) == 2
    assert "no .frost files" in capsys.readouterr().err


# ------------------------------------- stdin, brief, watch, git revisions

def test_a_script_arrives_on_standard_input(monkeypatch, capsys):
    """An editor buffer, a pipe, an agent holding text it just wrote. The
    analysis never needed a file; the MCP server already proves that."""
    monkeypatch.setattr("sys.stdin", io.StringIO('run "echo" with "hi"\n'))
    assert cli.main(["--check", "--no-policy", "-"]) == 0
    assert "<stdin>" in capsys.readouterr().out


def test_a_syntax_error_from_standard_input_still_points_at_a_line(
        monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("put ${x}\n"))
    assert cli.main(["--check", "--no-policy", "-"]) == 2
    assert "<stdin>:1" in capsys.readouterr().err


def test_running_a_script_from_standard_input_is_refused(monkeypatch,
                                                         capsys):
    """A script that runs wants its own standard input, and it cannot have
    both."""
    monkeypatch.setattr("sys.stdin", io.StringIO('put "x"\n'))
    assert cli.main(["-"]) == 2
    assert "for review" in capsys.readouterr().err


def test_brief_is_one_line(tmp_path, capsys):
    path = tmp_path / "s.frost"
    path.write_text('run "curl" with "https://x.example" within 5 seconds\n'
                    'put it into file "out.txt"\n')
    assert cli.main(["--brief", "--no-policy", str(path)]) == 0
    out = capsys.readouterr().out.strip()
    assert len(out.splitlines()) == 1
    assert "1 program" in out and "1 host" in out and "1 write" in out
    assert "verdict" in out


def test_brief_says_nothing_for_a_script_that_does_nothing(tmp_path, capsys):
    path = tmp_path / "s.frost"
    path.write_text('put "hello"\n')
    cli.main(["--brief", "--no-policy", str(path)])
    assert "nothing, verdict clean" in capsys.readouterr().out


def test_brief_honours_strict(tmp_path):
    path = tmp_path / "s.frost"
    path.write_text('run "rm" with "-rf", "/tmp/x"\n')
    assert cli.main(["--brief", "--no-policy", str(path)]) == 0
    assert cli.main(["--brief", "--strict", "--no-policy", str(path)]) == 1


def test_watch_reviews_once_and_stops_when_interrupted(tmp_path, capsys,
                                                       monkeypatch):
    """Bounded by a clock the test controls. A watch test that waited on a
    real edit would be a test that sometimes hangs the suite."""
    import time as real_time

    path = tmp_path / "s.frost"
    path.write_text('run "echo" with "one"\n')

    polls = {"n": 0}

    def stop_soon(_):
        polls["n"] += 1
        if polls["n"] >= 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(real_time, "sleep", stop_soon)
    assert cli.main(["--brief", "--no-policy", "--watch", str(path)]) == 0
    out = capsys.readouterr().out
    assert "watching" in out
    assert "1 program" in out


def test_watch_survives_a_file_that_is_not_there_yet(tmp_path, monkeypatch):
    """A file caught mid-save is the normal case, not a reason to stop."""
    import time as real_time

    polls = {"n": 0}

    def stop_soon(_):
        polls["n"] += 1
        if polls["n"] >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(real_time, "sleep", stop_soon)
    missing = tmp_path / "not-yet.frost"
    assert cli.main(["--brief", "--watch", str(missing)]) == 0


def test_diff_reads_a_git_revision(tmp_path, capsys):
    """`frost diff HEAD~1 deploy.frost` is the question a reviewer has."""
    import subprocess

    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}
    run = lambda *a: subprocess.run(a, cwd=tmp_path, env=env,
                                    capture_output=True, check=True)
    run("git", "init", "-q")
    script = tmp_path / "s.frost"
    script.write_text('run "echo" with "one"\n')
    run("git", "add", "s.frost")
    run("git", "commit", "-qm", "first")

    script.write_text('run "echo" with "one"\n'
                      'run "curl" with "https://x.example" within 5 seconds\n')

    here = os.getcwd()
    os.chdir(tmp_path)
    try:
        assert cli.main(["diff", "HEAD", "s.frost"]) == 3
    finally:
        os.chdir(here)
    out = capsys.readouterr().out
    assert "wider" in out and "curl" in out


def test_diff_prefers_a_file_that_exists_over_a_revision(tmp_path, capsys):
    """A file called HEAD is a file. Guessing otherwise is a surprise nobody
    could work around."""
    a = tmp_path / "a.frost"
    b = tmp_path / "b.frost"
    a.write_text('run "echo" with "x"\n')
    b.write_text('run "echo" with "x"\n')
    assert cli.main(["diff", str(a), str(b)]) == 0
    assert "unchanged" in capsys.readouterr().out


def test_diff_says_so_when_a_revision_does_not_exist(tmp_path, capsys):
    script = tmp_path / "s.frost"
    script.write_text('run "echo" with "x"\n')
    assert cli.main(["diff", "nosuchrev", str(script)]) == 2
    assert "neither a file nor a revision" in capsys.readouterr().err

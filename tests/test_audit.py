from evidenceshield.audit import AuditLog, verify_chain


def _log(tmp_path, n=5):
    p = tmp_path / "a.jsonl"
    a = AuditLog(p, "run")
    for i in range(n):
        a.log("e", {"i": i})
    return p, a


def test_chain_verifies(tmp_path):
    p, a = _log(tmp_path)
    ok, line, msg = verify_chain(p)
    assert ok and msg.endswith(a.head)


def test_chain_resumes_across_instances(tmp_path):
    p, _ = _log(tmp_path)
    b = AuditLog(p, "run2")
    b.log("e", {"i": 99})
    assert verify_chain(p)[0]


def test_edit_delete_reorder_detected(tmp_path):
    p, _ = _log(tmp_path)
    lines = p.read_text().splitlines()
    for bad in (lines[:1] + [lines[1].replace('"i":1', '"i":7')] + lines[2:],
                lines[:1] + lines[2:],
                [lines[1], lines[0]] + lines[2:]):
        p.write_text("\n".join(bad) + "\n")
        assert not verify_chain(p)[0]

from config.scope import ScopeContract


def test_nuclei_scanner_args_bound_severity_and_tags():
    args = ScopeContract.for_target("https://example.test/").scanner_args(
        "nuclei", "https://example.test/"
    )
    assert args[args.index("-severity") + 1] == "critical,high"
    assert "-tags" in args

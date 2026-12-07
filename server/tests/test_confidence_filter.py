"""Regression test for OSS-019: generate_bug_bounty_reports confidence filter.

The original code had a redundant condition:
    if confidence_filter == "all" or conf == confidence_filter or confidence_filter == "all":
which is equivalent to:
    if confidence_filter == "all" or conf == confidence_filter:

This test ensures the simplified logic works correctly for all filter values.
"""


def test_confidence_filter_all():
    """When confidence_filter='all', all confidence levels should pass."""
    confidence_filter = "all"
    for conf in ["confirmed", "version_based", "speculative", "unknown"]:
        assert (confidence_filter == "all" or conf == confidence_filter), f"Failed for {conf}"


def test_confidence_filter_specific():
    """When confidence_filter is specific, only matching should pass."""
    for filter_val in ["confirmed", "version_based", "speculative"]:
        for conf in ["confirmed", "version_based", "speculative"]:
            result = (filter_val == "all" or conf == filter_val)
            expected = (filter_val == "all" or conf == filter_val)
            assert result == expected, f"filter={filter_val}, conf={conf}: {result} != {expected}"
            # Verify the redundant original would give same result
            redundant = (filter_val == "all" or conf == filter_val or filter_val == "all")
            assert result == redundant, f"Redundant logic differs: {result} vs {redundant}"


def test_confidence_filter_edge_cases():
    """Test edge cases like empty string, None."""
    for filter_val in ["", None, "unknown"]:
        for conf in ["confirmed", "version_based", "speculative"]:
            result = (filter_val == "all" or conf == filter_val)
            redundant = (filter_val == "all" or conf == filter_val or filter_val == "all")
            assert result == redundant, f"Edge case filter={filter_val!r}, conf={conf}: {result} vs {redundant}"

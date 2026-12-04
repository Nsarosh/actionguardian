"""Expression extraction / parsing / classification tests (ARCH §2.3, §6.1)."""
from __future__ import annotations

from actionguardian.expressions import (
    TrustLevel, classify_context, extract_expressions, parse_action_ref,
    parse_expression_paths, ref_kind,
)


def test_extract_simple_with_span():
    exprs = extract_expressions('echo "${{ github.event.issue.title }}"')
    assert len(exprs) == 1
    assert exprs[0].inner.strip() == "github.event.issue.title"
    assert exprs[0].paths == ("github.event.issue.title",)


def test_extract_multiple_and_line_offsets():
    text = 'line1 ${{ github.sha }}\nline2 ${{ github.event.issue.body }}'
    exprs = extract_expressions(text)
    assert len(exprs) == 2
    assert exprs[0].line_offset == 0
    assert exprs[1].line_offset == 1


def test_quoted_strings_are_not_references():
    exprs = extract_expressions("""${{ contains(github.event.issue.title, 'github.event.fake') }}""")
    assert exprs[0].paths == ("github.event.issue.title",)


def test_index_access_equals_dot_form():
    a = parse_expression_paths("github.event['pull_request'].title")
    b = parse_expression_paths("github.event.pull_request.title")
    assert a == b == ["github.event.pull_request.title"]
    c = parse_expression_paths("github.event.commits[0].message")
    assert c == ["github.event.commits.message"]


def test_uncertain_unclosed_expression():
    exprs = extract_expressions('echo "${{ github.event.issue.title }')
    assert len(exprs) == 1
    assert exprs[0].uncertain is True


def test_classify_untrusted_sources():
    for path in ("github.event.pull_request.title", "github.event.issue.body",
                 "github.event.comment.body", "github.event.review.body",
                 "github.event.pull_request.head.ref", "github.head_ref",
                 "github.event.commits.message", "github.event.inputs.name",
                 "github.event.client_payload.foo", "github.event.pull_request.user.login"):
        assert classify_context(path) is TrustLevel.UNTRUSTED, path


def test_classify_unknown_fails_closed():
    # Any other github.event.* leaf is UNKNOWN, never silently trusted.
    assert classify_context("github.event.pull_request.merged") is TrustLevel.UNKNOWN
    assert classify_context("github.event.something_new") is TrustLevel.UNKNOWN


def test_classify_trusted_and_secret():
    assert classify_context("github.sha") is TrustLevel.TRUSTED
    assert classify_context("github.repository") is TrustLevel.TRUSTED
    assert classify_context("secrets.MY_TOKEN") is TrustLevel.SECRET
    assert classify_context("vars.ENV") is TrustLevel.TRUSTED
    assert classify_context("env.FOO") is TrustLevel.TAINTED
    assert classify_context("steps.build.outputs.x") is TrustLevel.TAINTED


def test_classify_ref_fork_dependent():
    assert classify_context("github.ref", fork_trigger=True) is TrustLevel.UNTRUSTED
    assert classify_context("github.ref", fork_trigger=False) is TrustLevel.TRUSTED


def test_action_ref_parsing():
    ref = parse_action_ref("actions/checkout@v4")
    assert (ref.owner, ref.repo, ref.ref) == ("actions", "checkout", "v4")
    assert ref_kind("v4") == "tag"
    assert ref_kind("v4.2.2") == "tag"
    assert ref_kind("main") == "branch"
    assert ref_kind("") == "none"
    assert ref_kind("11bd71901bbe5b1630ceea73d27597364c9af683") == "sha"
    assert parse_action_ref("docker://alpine:3.19").kind == "docker"
    assert parse_action_ref("docker://alpine@sha256:abc").digest == "sha256:abc"
    assert parse_action_ref("./local").kind == "local"
    assert parse_action_ref("owner/repo/.github/workflows/x.yml@v4").kind == "reusable-workflow"
    assert parse_action_ref("actions/checkout@${{ github.ref }}").kind == "expression"

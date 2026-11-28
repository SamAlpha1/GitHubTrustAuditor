import unittest

from compare_audits import compare_reports


def report(score, findings, username="SamAlpha1", scan_mode="account"):
    return {
        "schema_version": 1,
        "username": username,
        "scan_mode": scan_mode,
        "score": {"total": score},
        "coverage": {"files_seen": 10, "files_scanned": 9},
        "repositories": [{"full_name": "SamAlpha1/demo", "findings": findings}],
    }


def finding(rule="OUTBOUND_POST", path="src/app.py", summary="Outbound request", line=10):
    return {"rule_id": rule, "path": path, "summary": summary, "line": line}


class CompareAuditsTests(unittest.TestCase):
    def test_reports_new_and_resolved_findings(self):
        before = report(90, [finding("OLD_RULE", "old.py", "Old finding")])
        after = report(94, [finding("NEW_RULE", "new.py", "New finding")])
        result = compare_reports(before, after)
        self.assertEqual(result["score"]["delta"], 4)
        self.assertEqual(result["findings"]["baseline"], 1)
        self.assertEqual(result["findings"]["current"], 1)
        self.assertEqual(result["findings"]["new"][0]["rule_id"], "NEW_RULE")
        self.assertEqual(result["findings"]["resolved"][0]["rule_id"], "OLD_RULE")

    def test_line_number_only_change_is_not_new_finding(self):
        before = report(90, [finding(line=10)])
        after = report(90, [finding(line=42)])
        result = compare_reports(before, after)
        self.assertEqual(result["findings"]["new"], [])
        self.assertEqual(result["findings"]["resolved"], [])

    def test_duplicate_findings_are_counted(self):
        before = report(90, [finding(), finding()])
        after = report(90, [finding()])
        result = compare_reports(before, after)
        self.assertEqual(result["findings"]["resolved"][0]["count"], 1)

    def test_different_targets_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "same account"):
            compare_reports(report(90, []), report(90, [], username="someone-else"))

    def test_different_scan_modes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "same scan mode"):
            compare_reports(report(90, [], scan_mode="account"), report(90, [], scan_mode="repository"))


    def test_markdown_export_contains_summary_and_finding_rows(self):
        from compare_audits import render_markdown

        before = report(90, [finding("OLD_RULE", "old.py", "Old | finding")])
        after = report(94, [finding("NEW_RULE", "new.py", "New `finding`")])
        rendered = render_markdown(compare_reports(before, after))
        self.assertIn("# Audit comparison: SamAlpha1", rendered)
        self.assertIn("90 → 94 (+4)", rendered)
        self.assertIn("New findings", rendered)
        self.assertIn("SamAlpha1/demo", rendered)
        self.assertIn(r"Old \\| finding", rendered)
        self.assertIn(r"New \`finding\\`", rendered)

    def test_markdown_export_handles_empty_changes(self):
        from compare_audits import render_markdown

        result = compare_reports(report(90, []), report(90, []))
        rendered = render_markdown(result)
        self.assertIn("## New findings\\n\\nNone.", rendered)
        self.assertIn("## Resolved findings\\n\\nNone.", rendered)

if __name__ == "__main__":
    unittest.main()

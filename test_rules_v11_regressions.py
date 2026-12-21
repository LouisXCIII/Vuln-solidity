import os
import unittest

# Flags are import-time constants in the analyzer/rule modules.
os.environ.update({
    "ANALYZER_RULES_V4": "1",
    "RULES_ACC_V2": "1",
    "RULES_DOS_V2": "1",
    "RULES_V11": "1",
    "PIPELINE_FIX_V3": "1",
    "PIPELINE_FIX_V4": "1",
})

import acc_v2
import dos_v2
import vulnerability_analyzer as va


class RulesV11RegressionTests(unittest.TestCase):
    def test_reversed_balance_withdraw_is_access_control_anchor(self):
        source = """pragma solidity ^0.4.24;
contract Wallet {
 mapping(address => uint256) balances;
 function withdraw(uint256 amount) public {
  require(amount >= balances[msg.sender]);
  msg.sender.transfer(amount);
  balances[msg.sender] -= amount;
 }
}"""
        func = """function withdraw(uint256 amount) public {
  require(amount >= balances[msg.sender]);
  msg.sender.transfer(amount);
  balances[msg.sender] -= amount;
 }"""
        hits = acc_v2.detect(func, acc_v2.AccInfo(source))
        balrev = [hit for hit in hits if hit[2] == "ACC_BALREV"]
        self.assertEqual(1, len(balrev), hits)
        self.assertIn("require(amount >= balances[msg.sender])", balrev[0][1])
        self.assertEqual("A7", balrev[0][3])
        self.assertEqual("C", acc_v2.TIER["ACC_BALREV"])   # merged at tier C (one SmartBugs case, no blind audit)
        self.assertEqual([0, 1, 2, 3], acc_v2.balance_reversal_crit_rel(func))

    def test_correct_balance_guard_is_not_balrev(self):
        source = """pragma solidity ^0.4.24;
contract Wallet { mapping(address => uint) balances;
 function withdraw(uint amount) public {
  require(balances[msg.sender] >= amount);
  msg.sender.transfer(amount);
  balances[msg.sender] -= amount;
 }
}"""
        func = """function withdraw(uint amount) public {
  require(balances[msg.sender] >= amount);
  msg.sender.transfer(amount);
  balances[msg.sender] -= amount;
 }"""
        hits = acc_v2.detect(func, acc_v2.AccInfo(source))
        self.assertFalse(any(hit[2] == "ACC_BALREV" for hit in hits), hits)

    def test_modern_checked_subtraction_is_not_balrev(self):
        source = """pragma solidity ^0.8.20;
contract Wallet { mapping(address => uint) balances;
 function withdraw(uint amount) public {
  require(amount >= balances[msg.sender]);
  payable(msg.sender).transfer(amount);
  balances[msg.sender] -= amount;
 }
}"""
        func = source[source.index("function"):source.rindex("}")]
        hits = acc_v2.detect(func, acc_v2.AccInfo(source))
        self.assertFalse(any(hit[2] == "ACC_BALREV" for hit in hits), hits)

    def test_constructor_seeded_reverting_send_loop_is_dos(self):
        source = """pragma solidity 0.4.24;
contract Refunder {
 address[] refundAddresses;
 mapping(address => uint) refunds;
 constructor() public { refundAddresses.push(address(1)); refundAddresses.push(address(2)); }
 function refundAll() public {
  for (uint x; x < refundAddresses.length; x++) {
   require(refundAddresses[x].send(refunds[refundAddresses[x]]));
  }
 }
}"""
        hits = dos_v2.detect_file(source)
        fallback = [hit for hit in hits if hit["pid"] == "DOS_D1_LOOP_REVERT"]
        self.assertEqual(1, len(fallback), hits)
        self.assertIn("refundAddresses[x]", fallback[0]["meta"])
        self.assertEqual("C", dos_v2.TIER["DOS_D1_LOOP_REVERT"])

    def test_unchecked_send_loop_does_not_fire_reverting_rule(self):
        source = """pragma solidity 0.4.24;
contract Refunder { address[] refundAddresses; mapping(address => uint) refunds;
 constructor() public { refundAddresses.push(address(1)); refundAddresses.push(address(2)); }
 function refundAll() public {
  for (uint x; x < refundAddresses.length; x++) {
   refundAddresses[x].send(refunds[refundAddresses[x]]);
  }
 }
}"""
        hits = dos_v2.detect_file(source)
        self.assertFalse(any(hit["pid"] == "DOS_D1_LOOP_REVERT" for hit in hits), hits)

    @unittest.skip("needs the vulnerability_analyzer RULES_V11 changes, held until gated (AUDIT_external_agent_2026-12-19.md)")
    def test_gas_hit_does_not_cross_suppress_legacy_dos(self):
        analyzer = va.UltimateVulnerabilityAnalyzer.__new__(va.UltimateVulnerabilityAnalyzer)
        analyzer.source_code = "function f() public { for (;;) { require(a.send(1)); } }"
        old = va.VulnerabilityResult(
            vuln_type="DenialOfService",
            severity=va.Severity.MEDIUM,
            confidence=va.Confidence.MEDIUM,
            evidence=["for (;;)"],
            description="legacy dos",
            pattern_id="DOS_006",
        )
        old._rel_line = 0
        original = va._dosv2.detect_function
        try:
            va._dosv2.detect_function = lambda _func, _file: [{
                "pid": "GAS_G1", "rel": 0, "cls": "GasException",
                "tier": "C", "code": "for (;;)" , "crit1": []
            }]
            out = analyzer._dosv2_apply([old], analyzer.source_code, "f")
        finally:
            va._dosv2.detect_function = original
        self.assertTrue(any(v.pattern_id == "DOS_006" for v in out),
                        [(v.pattern_id, v.vuln_type) for v in out])

    @unittest.skip("needs the vulnerability_analyzer RULES_V11 changes, held until gated (AUDIT_external_agent_2026-12-19.md)")
    def test_timestamp_keyword_in_comment_is_removed(self):
        func = """function refundAll() public {
 require(payees[0].send(1)); // now a failure blocks all
}"""
        analyzer = va.UltimateVulnerabilityAnalyzer.__new__(va.UltimateVulnerabilityAnalyzer)
        analyzer.source_code = "contract C {\n" + func + "\n}"
        finding = va.VulnerabilityResult(
            vuln_type="Timestamp",
            severity=va.Severity.MEDIUM,
            confidence=va.Confidence.MEDIUM,
            evidence=["now"],
            description="raw TIME_003",
            code_snippet="require(payees[0].send(1)); // now a failure blocks all",
            pattern_id="TIME_003",
        )
        finding._rel_line = 1
        out = analyzer._v4_postprocess([finding], func)
        self.assertEqual([], out)


if __name__ == "__main__":
    unittest.main()

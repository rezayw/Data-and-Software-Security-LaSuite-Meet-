#!/usr/bin/env python3
"""
OAuth2 Vulnerability Configuration Checker
Helps identify specific misconfigurations
"""

import json
from typing import Dict, List, Tuple
import re

class VulnerabilityChecker:
    """Check for OAuth2 scope misuse patterns"""
    
    VULNERABILITY_PATTERNS = {
        "email_in_scope": {
            "pattern": r"scope.*email|scope.*@|delegate.*scope",
            "severity": "CRITICAL",
            "description": "Scope parameter accepts email addresses (user delegation vulnerability)"
        },
        "missing_scope_validation": {
            "pattern": r"format:\s*email|type:\s*string.*email",
            "severity": "HIGH",
            "description": "Format 'email' on scope field indicates email acceptance"
        },
        "vague_scope_documentation": {
            "pattern": r"act on behalf|delegate.*user|imperson",
            "severity": "MEDIUM",
            "description": "Documentation mentions user delegation via scope parameter"
        }
    }
    
    @staticmethod
    def check_yaml_file(filepath: str) -> Tuple[bool, List[Dict]]:
        """Check YAML file for vulnerability patterns"""
        issues = []
        
        try:
            with open(filepath, 'r') as f:
                content = f.read()
            
            for pattern_name, pattern_info in VulnerabilityChecker.VULNERABILITY_PATTERNS.items():
                matches = re.finditer(pattern_info["pattern"], content, re.IGNORECASE | re.MULTILINE)
                
                for match in matches:
                    # Get line number
                    line_num = content[:match.start()].count('\n') + 1
                    
                    issues.append({
                        "type": pattern_name,
                        "severity": pattern_info["severity"],
                        "description": pattern_info["description"],
                        "line": line_num,
                        "matched_text": match.group(0)[:50]
                    })
            
            has_vulnerability = any(issue["severity"] == "CRITICAL" for issue in issues)
            return has_vulnerability, issues
            
        except FileNotFoundError:
            return False, [{"error": f"File not found: {filepath}"}]
        except Exception as e:
            return False, [{"error": str(e)}]
    
    @staticmethod
    def print_report(filepath: str, has_vulnerability: bool, issues: List[Dict]):
        """Print vulnerability report"""
        print("\n" + "="*70)
        print(f"OAuth2 Vulnerability Scan Report: {filepath}")
        print("="*70 + "\n")
        
        if not issues:
            print("✓ No issues found\n")
            return
        
        # Group by severity
        critical = [i for i in issues if i.get("severity") == "CRITICAL"]
        high = [i for i in issues if i.get("severity") == "HIGH"]
        medium = [i for i in issues if i.get("severity") == "MEDIUM"]
        
        if critical:
            print(f"🔴 CRITICAL ({len(critical)}):")
            for issue in critical:
                print(f"  └─ Line {issue.get('line', '?')}: {issue.get('description')}")
                print(f"     Match: {issue.get('matched_text', '')}")
        
        if high:
            print(f"\n🟠 HIGH ({len(high)}):")
            for issue in high:
                print(f"  └─ Line {issue.get('line', '?')}: {issue.get('description')}")
        
        if medium:
            print(f"\n🟡 MEDIUM ({len(medium)}):")
            for issue in medium:
                print(f"  └─ Line {issue.get('line', '?')}: {issue.get('description')}")
        
        print("\n" + "="*70)
        if has_vulnerability:
            print("⚠️  VULNERABILITY DETECTED - Immediate remediation required!")
        else:
            print("✓ No critical vulnerabilities detected")
        print("="*70 + "\n")

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python check_yaml.py <filepath>")
        print("Example: python check_yaml.py ../docs/resource_server.yaml")
        sys.exit(1)
    
    filepath = sys.argv[1]
    has_vuln, issues = VulnerabilityChecker.check_yaml_file(filepath)
    VulnerabilityChecker.print_report(filepath, has_vuln, issues)
    
    sys.exit(1 if has_vuln else 0)

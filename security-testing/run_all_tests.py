#!/usr/bin/env python3
"""
OAuth2 Vulnerability Test Runner
Runs all security tests dan generates report
"""

import subprocess
import sys
import os
import json
from datetime import datetime

class TestRunner:
    """Run all OAuth2 security tests"""
    
    def __init__(self):
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "tests": {}
        }
    
    def run_yaml_check(self):
        """Run YAML vulnerability check"""
        print("\n" + "="*70)
        print("🔍 Running YAML Static Analysis...")
        print("="*70)
        
        try:
            result = subprocess.run(
                ["python3", "check_yaml.py", "../docs/resource_server.yaml"],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            self.results["tests"]["yaml_analysis"] = {
                "status": "completed",
                "exit_code": result.returncode,
                "output": result.stdout,
                "errors": result.stderr
            }
            
            print(result.stdout)
            if result.stderr:
                print(f"Errors: {result.stderr}")
                
            return result.returncode == 0
            
        except Exception as e:
            print(f"❌ Error running YAML check: {e}")
            return False
    
    def run_impersonation_tests(self, target_url="http://localhost:8071"):
        """Run OAuth2 impersonation tests"""
        print("\n" + "="*70)
        print("🔐 Running OAuth2 Impersonation Tests...")
        print("="*70)
        
        try:
            result = subprocess.run(
                ["python3", "test_oauth_impersonation.py", target_url],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            self.results["tests"]["impersonation_tests"] = {
                "status": "completed",
                "exit_code": result.returncode,
                "output": result.stdout,
                "errors": result.stderr
            }
            
            print(result.stdout)
            if result.stderr:
                print(f"Errors: {result.stderr}")
            
            return result.returncode == 0
            
        except Exception as e:
            print(f"❌ Error running impersonation tests: {e}")
            return False
    
    def generate_report(self):
        """Generate summary report"""
        print("\n" + "="*70)
        print("📊 SECURITY TEST REPORT")
        print("="*70)
        print(f"\nTimestamp: {self.results['timestamp']}")
        print(f"\nTests Executed: {len(self.results['tests'])}")
        
        for test_name, test_result in self.results["tests"].items():
            status = "✓ PASS" if test_result["exit_code"] == 0 else "✗ FAIL"
            print(f"  {status}: {test_name}")
        
        print("\n" + "="*70)
        
        # Save JSON report
        report_file = f"security_test_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        try:
            with open(report_file, 'w') as f:
                json.dump(self.results, f, indent=2)
            print(f"✓ Report saved to: {report_file}")
        except Exception as e:
            print(f"⚠ Could not save report: {e}")
    
    def run_all(self, target_url="http://localhost:8071"):
        """Run all security tests"""
        print("\n" + "╔" + "="*68 + "╗")
        print("║" + " "*68 + "║")
        print("║" + "   🔐 OAUTH2 SCOPE MISUSE VULNERABILITY TEST SUITE".center(68) + "║")
        print("║" + " "*68 + "║")
        print("╚" + "="*68 + "╝")
        
        # Check Python version
        if sys.version_info < (3, 8):
            print("❌ Python 3.8+ required")
            return 1
        
        # Check dependencies
        try:
            import requests
            import jwt
        except ImportError as e:
            print(f"❌ Missing dependency: {e}")
            print("   Install with: pip install -r requirements.txt")
            return 1
        
        # Run tests
        yaml_ok = self.run_yaml_check()
        tests_ok = self.run_impersonation_tests(target_url)
        
        # Generate report
        self.generate_report()
        
        # Summary
        print("\n" + "="*70)
        if yaml_ok and tests_ok:
            print("✓ All tests passed successfully!")
            print("="*70)
            return 0
        else:
            print("⚠ Some tests failed. Review output above.")
            print("="*70)
            return 1

def main():
    """Main entry point"""
    target_url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8071"
    
    runner = TestRunner()
    exit_code = runner.run_all(target_url)
    
    sys.exit(exit_code)

if __name__ == "__main__":
    main()

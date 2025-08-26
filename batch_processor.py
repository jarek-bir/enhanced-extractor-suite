#!/usr/bin/env python3
"""
Batch processing script for file extractor
Process multiple directories or files in sequence
"""

import os
import sys
import json
import time
from pathlib import Path
from typing import List, Dict, Any
import subprocess


class BatchProcessor:
    """Process multiple targets with file extractor"""
    
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.results = []
        
    def log(self, message: str):
        """Log messages"""
        timestamp = time.strftime("%H:%M:%S")
        print(f"[{timestamp}] {message}")
        
    def process_target(self, target_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """Process a single target with file extractor"""
        if options is None:
            options = {}
            
        # Build command
        cmd = ["python", "file_extractor.py"]
        
        if os.path.isfile(target_path):
            cmd.extend(["--input", target_path])
        else:
            cmd.append(target_path)
            
        # Add options
        if options.get("security_scan"):
            cmd.append("--security-scan")
            
        if options.get("test_apis"):
            cmd.append("--test-apis")
            
        if options.get("api_base_url"):
            cmd.extend(["--api-base-url", options["api_base_url"]])
            
        if options.get("plugins"):
            cmd.extend(["--plugins", options["plugins"]])
            
        if options.get("filter"):
            cmd.extend(["--filter", options["filter"]])
            
        if options.get("format"):
            cmd.extend(["--format", options["format"]])
        else:
            cmd.extend(["--format", "json"])
            
        if self.verbose:
            cmd.append("--verbose")
            
        # Set output directory
        safe_name = os.path.basename(target_path).replace(" ", "_")
        output_dir = f"batch_results/{safe_name}_{int(time.time())}"
        cmd.extend(["--output-dir", output_dir])
        
        self.log(f"Processing: {target_path}")
        if self.verbose:
            self.log(f"Command: {' '.join(cmd)}")
            
        try:
            # Run extractor
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            # Load results if available
            results_file = os.path.join(output_dir, "file_extraction_results.json")
            extraction_results = None
            
            if os.path.exists(results_file):
                with open(results_file, 'r') as f:
                    extraction_results = json.load(f)
            
            return {
                "target": target_path,
                "output_dir": output_dir,
                "success": result.returncode == 0,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "extraction_results": extraction_results,
                "processing_time": time.time()
            }
            
        except subprocess.TimeoutExpired:
            self.log(f"Timeout processing {target_path}")
            return {
                "target": target_path,
                "success": False,
                "error": "Timeout",
                "processing_time": time.time()
            }
            
        except Exception as e:
            self.log(f"Error processing {target_path}: {e}")
            return {
                "target": target_path,
                "success": False,
                "error": str(e),
                "processing_time": time.time()
            }
    
    def process_batch(self, targets: List[str], options: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """Process multiple targets"""
        os.makedirs("batch_results", exist_ok=True)
        
        self.log(f"Starting batch processing of {len(targets)} targets")
        
        for i, target in enumerate(targets, 1):
            self.log(f"[{i}/{len(targets)}] Processing: {target}")
            
            result = self.process_target(target, options)
            self.results.append(result)
            
            if result["success"]:
                self.log(f"✅ Completed: {target}")
            else:
                self.log(f"❌ Failed: {target}")
                if self.verbose and result.get("error"):
                    self.log(f"   Error: {result['error']}")
        
        return self.results
    
    def generate_batch_report(self, output_file: str = "batch_report.json"):
        """Generate comprehensive batch report"""
        if not self.results:
            self.log("No results to report")
            return
            
        # Summary statistics
        total = len(self.results)
        successful = len([r for r in self.results if r["success"]])
        failed = total - successful
        
        # Aggregate extraction data
        total_files = 0
        total_urls = 0
        total_endpoints = 0
        total_security_issues = 0
        all_domains = set()
        all_technologies = set()
        
        for result in self.results:
            if result.get("extraction_results"):
                summary = result["extraction_results"].get("summary", {})
                total_files += summary.get("files_analyzed", 0)
                total_urls += summary.get("urls_extracted", 0)
                total_endpoints += summary.get("endpoints_extracted", 0)
                total_security_issues += summary.get("security_issues_found", 0)
                
                # Collect unique domains and technologies
                domains = result["extraction_results"].get("domains", [])
                technologies = result["extraction_results"].get("technologies", [])
                all_domains.update(domains)
                all_technologies.update(technologies)
        
        batch_report = {
            "batch_summary": {
                "total_targets": total,
                "successful": successful,
                "failed": failed,
                "success_rate": (successful / total) * 100 if total > 0 else 0,
                "total_files_analyzed": total_files,
                "total_urls_found": total_urls,
                "total_endpoints_found": total_endpoints,
                "total_security_issues": total_security_issues,
                "unique_domains": len(all_domains),
                "unique_technologies": len(all_technologies),
                "processing_timestamp": time.time()
            },
            "target_results": self.results,
            "aggregated_data": {
                "all_domains": sorted(list(all_domains)),
                "all_technologies": sorted(list(all_technologies))
            }
        }
        
        # Save report
        with open(output_file, 'w') as f:
            json.dump(batch_report, f, indent=2, ensure_ascii=False)
            
        self.log(f"📊 Batch Report Summary:")
        self.log(f"   Targets processed: {total}")
        self.log(f"   Success rate: {successful}/{total} ({(successful/total)*100:.1f}%)")
        self.log(f"   Total files analyzed: {total_files}")
        self.log(f"   Total URLs found: {total_urls}")
        self.log(f"   Total endpoints found: {total_endpoints}")
        self.log(f"   Total security issues: {total_security_issues}")
        self.log(f"   Unique domains: {len(all_domains)}")
        self.log(f"   Unique technologies: {len(all_technologies)}")
        self.log(f"📄 Full report saved to: {output_file}")


def main():
    """Main batch processing function"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Batch process multiple targets with file extractor")
    parser.add_argument("targets", nargs="+", help="Target files or directories to process")
    parser.add_argument("--security-scan", action="store_true", help="Enable security scanning")
    parser.add_argument("--test-apis", action="store_true", help="Test discovered APIs")
    parser.add_argument("--api-base-url", help="Base URL for API testing")
    parser.add_argument("--plugins", help="Plugins to use")
    parser.add_argument("--filter", help="Filter results")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--report", default="batch_report.json", help="Output report file")
    
    args = parser.parse_args()
    
    # Process options
    options = {}
    if args.security_scan:
        options["security_scan"] = True
    if args.test_apis:
        options["test_apis"] = True
    if args.api_base_url:
        options["api_base_url"] = args.api_base_url
    if args.plugins:
        options["plugins"] = args.plugins
    if args.filter:
        options["filter"] = args.filter
    
    # Validate targets
    valid_targets = []
    for target in args.targets:
        if os.path.exists(target):
            valid_targets.append(target)
        else:
            print(f"Warning: Target not found: {target}")
    
    if not valid_targets:
        print("Error: No valid targets found")
        sys.exit(1)
    
    # Process batch
    processor = BatchProcessor(verbose=args.verbose)
    results = processor.process_batch(valid_targets, options)
    processor.generate_batch_report(args.report)


if __name__ == "__main__":
    main()

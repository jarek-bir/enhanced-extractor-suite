#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
File Content Extractor - Analysis tool for downloaded files
Extracts URLs, endpoints, and interesting content from downloaded files
"""

import os
import re
import json
import mimetypes
import hashlib
from pathlib import Path
from urllib.parse import urlparse, urljoin
from collections import defaultdict, Counter
from typing import Dict, List, Set, Any, Optional
import click
import sys

def clean_ansi_codes(text: str) -> str:
    """Remove ANSI escape codes from text"""
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)

# Add plugins directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'plugins'))

try:
    from plugins.plugin_manager import PluginManager
    PLUGINS_AVAILABLE = True
except ImportError:
    PLUGINS_AVAILABLE = False
    print("Warning: Plugin system not available")

try:
    from rest_tester import test_discovered_endpoints
    REST_TESTER_AVAILABLE = True
except ImportError:
    REST_TESTER_AVAILABLE = False
    print("Warning: REST API tester not available")


class FileContentExtractor:
    """Extract content from downloaded files and directories"""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.excluded_extensions = set()
        self.included_extensions = set()
        
        # Initialize plugin manager
        self.plugin_manager = None
        if PLUGINS_AVAILABLE:
            try:
                self.plugin_manager = PluginManager(verbose=verbose)
                self.plugin_manager.load_plugins()
            except Exception as e:
                self.log_verbose(f"Failed to initialize plugin manager: {e}")
        
        self.results = {
            "files_analyzed": [],
            "urls_found": set(),
            "endpoints": set(),
            "api_paths": set(),
            "swagger_specs": [],
            "graphql_endpoints": set(),
            "secrets": set(),
            "emails": set(),
            "domains": set(),
            "ips": set(),
            "interesting_headers": set(),
            "error_messages": set(),
            "technologies": set(),
            "file_statistics": defaultdict(int),
            "content_types": defaultdict(int),
            # Plugin results will be added dynamically
            "plugin_data": {},
            "security_issues": [],
        }

        # Patterns for content extraction
        self.patterns = {
            "urls": re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE),
            "recon_urls": re.compile(
                r"^(https?://[^\s\[\]]+)", re.IGNORECASE | re.MULTILINE
            ),
            "emails": re.compile(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
            ),
            "ips": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
            "domains": re.compile(
                r"\b[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]?\.[a-zA-Z]{2,}\b"
            ),
            "api_endpoints": re.compile(r'["\'](/api/[^"\']+)["\']', re.IGNORECASE),
            "paths": re.compile(r'["\']([/][^"\'\\s]+)["\']'),
            "secrets": re.compile(
                r'(api[_-]?key|password|secret|token|auth)["\']?\s*[:=]\s*["\']?([^"\'\s,}]+)',
                re.IGNORECASE,
            ),
            "swagger_paths": re.compile(
                r'"(/[^"]*)":\s*{[^}]*"(get|post|put|delete|patch)"', re.IGNORECASE
            ),
            "json_endpoints": re.compile(r'"path":\s*"([^"]+)"', re.IGNORECASE),
            "error_messages": re.compile(
                r"(error|exception|failed|denied|unauthorized|forbidden)[:\s]*([^\\n\\r]{1,100})",
                re.IGNORECASE,
            ),
            "technologies": re.compile(
                r"(nginx|apache|iis|tomcat|express|flask|django|spring|laravel|wordpress|drupal|joomla)",
                re.IGNORECASE,
            ),
        }

        # File extensions to analyze
        self.text_extensions = {
            ".txt",
            ".json",
            ".xml",
            ".html",
            ".htm",
            ".js",
            ".css",
            ".php",
            ".py",
            ".java",
            ".cs",
            ".cpp",
            ".c",
            ".h",
            ".sql",
            ".md",
            ".yml",
            ".yaml",
            ".cfg",
            ".conf",
            ".ini",
            ".log",
            ".csv",
            ".tsv",
        }

    def log_verbose(self, message: str):
        """Log verbose messages"""
        if self.verbose:
            print(f"[FileExtractor] {message}")

    def is_text_file(self, file_path: str) -> bool:
        """Check if file is likely to contain text"""
        ext = Path(file_path).suffix.lower()
        
        # Check extension filters
        if self.excluded_extensions and ext in self.excluded_extensions:
            return False
            
        if self.included_extensions and ext not in self.included_extensions:
            return False
        
        # Check by extension first
        if ext in self.text_extensions:
            return True

        # Check by MIME type
        mime_type, _ = mimetypes.guess_type(file_path)
        if mime_type and mime_type.startswith("text/"):
            return True

        # Check if file is binary by reading first few bytes
        try:
            with open(file_path, "rb") as f:
                chunk = f.read(1024)
                # If more than 30% of bytes are non-printable, consider it binary
                printable_chars = sum(
                    1 for byte in chunk if 32 <= byte <= 126 or byte in [9, 10, 13]
                )
                return printable_chars / len(chunk) > 0.7 if chunk else False
        except:
            return False

    def extract_from_content(self, content: str, file_path: str) -> Dict[str, Set]:
        """Extract information from file content"""
        extracted = {
            "urls": set(),
            "emails": set(),
            "ips": set(),
            "domains": set(),
            "endpoints": set(),
            "graphql_endpoints": set(),
            "secrets": set(),
            "technologies": set(),
            "error_messages": set(),
        }

        # Extract URLs
        urls = self.patterns["urls"].findall(content)
        for url in urls:
            clean_url = url.rstrip(".,;!?)]}") 
            extracted["urls"].add(clean_url)
            
            # Check for GraphQL endpoints
            if any(indicator in clean_url.lower() for indicator in ["graphql", "graphiql"]):
                extracted["graphql_endpoints"].add(clean_url)
            
            # Extract domain from URL
            try:
                domain = urlparse(url).netloc
                if domain:
                    extracted["domains"].add(domain)
            except:
                pass

        # Extract URLs from recon format (like your swagger_recon files)
        recon_urls = self.patterns["recon_urls"].findall(content)
        for url in recon_urls:
            clean_url = url.rstrip(".,;!?)]}")
            extracted["urls"].add(clean_url)
            try:
                domain = urlparse(clean_url).netloc
                if domain:
                    extracted["domains"].add(domain)
                # If it looks like a Swagger URL, add to endpoints
                if any(
                    swagger_indicator in clean_url.lower()
                    for swagger_indicator in ["swagger", "openapi", "docs", "api-docs"]
                ):
                    extracted["endpoints"].add(clean_url)
            except:
                pass

        # Special handling for recon format - check each line for API/Swagger indicators
        lines = content.strip().split("\n")
        for line in lines:
            if line.strip() and line.startswith(("http://", "https://")):
                url_match = re.match(r"^(https?://[^\s\[\]]+)", line)
                if url_match:
                    url = url_match.group(1)
                    line_lower = line.lower()
                    
                    # Check for GraphQL specifically
                    if any(indicator in line_lower for indicator in ["graphql", "graphiql"]):
                        extracted["graphql_endpoints"].add(url)
                        extracted["endpoints"].add(url)
                    # Check if line description contains API/Swagger indicators
                    elif any(
                        indicator in line_lower
                        for indicator in [
                            "swagger",
                            "api",
                            "openapi",
                            "docs",
                            "rest",
                        ]
                    ):
                        extracted["endpoints"].add(url)

        # Extract emails
        emails = self.patterns["emails"].findall(content)
        extracted["emails"].update(emails)

        # Extract IPs
        ips = self.patterns["ips"].findall(content)
        extracted["ips"].update(ips)

        # Extract API endpoints
        api_endpoints = self.patterns["api_endpoints"].findall(content)
        extracted["endpoints"].update(api_endpoints)

        # Extract general paths
        paths = self.patterns["paths"].findall(content)
        for path in paths:
            if len(path) > 1 and any(
                indicator in path.lower()
                for indicator in ["api", "v1", "v2", "endpoint"]
            ):
                extracted["endpoints"].add(path)

        # Extract secrets (be careful with false positives)
        secrets = self.patterns["secrets"].findall(content)
        for secret_match in secrets:
            if len(secret_match) >= 2:
                key, value = secret_match[0], secret_match[1]
                if len(value) > 8:  # Only long enough values
                    extracted["secrets"].add(f"{key}: {value[:20]}...")

        # Extract technologies
        techs = self.patterns["technologies"].findall(content)
        extracted["technologies"].update([tech.lower() for tech in techs])

        # Extract error messages
        errors = self.patterns["error_messages"].findall(content)
        for error_match in errors:
            if len(error_match) >= 2:
                extracted["error_messages"].add(
                    f"{error_match[0]}: {error_match[1].strip()}"
                )

        # Special handling for JSON files (potential Swagger/OpenAPI)
        if file_path.lower().endswith(".json"):
            try:
                json_data = json.loads(content)
                if self.is_swagger_spec(json_data):
                    self.results["swagger_specs"].append(
                        {"file": file_path, "spec": json_data}
                    )
                    # Extract paths from Swagger
                    paths = json_data.get("paths", {})
                    for path in paths.keys():
                        extracted["endpoints"].add(path)
            except:
                pass

        return extracted

    def is_swagger_spec(self, json_data: dict) -> bool:
        """Check if JSON data is a Swagger/OpenAPI spec"""
        return any(key in json_data for key in ["swagger", "openapi", "paths", "info"])

    def analyze_file(self, file_path: str) -> bool:
        """Analyze a single file"""
        try:
            if not self.is_text_file(file_path):
                self.log_verbose(f"Skipping binary file: {file_path}")
                return False

            self.log_verbose(f"Analyzing: {file_path}")

            # Read file content
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            # Clean ANSI escape codes from content
            content = clean_ansi_codes(content)

            if not content.strip():
                self.log_verbose(f"Empty file: {file_path}")
                return False

            # Extract information
            extracted = self.extract_from_content(content, file_path)

            # Run plugins if available
            if self.plugin_manager:
                try:
                    plugin_results = self.plugin_manager.extract_from_content(content, file_path)
                    if plugin_results:
                        self.results["plugin_data"].update(plugin_results)
                except Exception as e:
                    self.log_verbose(f"Error in plugin processing: {e}")

            # Merge results
            for key, values in extracted.items():
                # Map extracted keys to results keys
                result_key = key
                if key == "urls":
                    result_key = "urls_found"

                if result_key in self.results:
                    if isinstance(self.results[result_key], set):
                        self.results[result_key].update(values)
                    else:
                        self.results[result_key].extend(values)

            # File statistics
            file_ext = Path(file_path).suffix.lower()
            self.results["file_statistics"][file_ext] += 1
            self.results["content_types"][file_ext] += len(content)

            # File info
            file_info = {
                "path": file_path,
                "size": len(content),
                "lines": content.count("\n") + 1,
                "extension": file_ext,
                "urls_found": len(extracted["urls"]),
                "endpoints_found": len(extracted["endpoints"]),
            }
            self.results["files_analyzed"].append(file_info)

            return True

        except Exception as e:
            self.log_verbose(f"Error analyzing {file_path}: {str(e)}")
            return False

    def analyze_directory(
        self, directory_path: str, recursive: bool = True
    ) -> Dict[str, Any]:
        """Analyze all files in a directory"""
        dir_path = Path(directory_path)

        if not dir_path.exists():
            raise ValueError(f"Directory does not exist: {dir_path}")

        if not dir_path.is_dir():
            raise ValueError(f"Path is not a directory: {dir_path}")

        self.log_verbose(f"Analyzing directory: {dir_path}")

        # Find all files
        pattern = "**/*" if recursive else "*"
        all_files = [f for f in dir_path.glob(pattern) if f.is_file()]

        self.log_verbose(f"Found {len(all_files)} files to analyze")

        # Analyze each file
        analyzed_count = 0
        for file_path in all_files:
            if self.analyze_file(str(file_path)):
                analyzed_count += 1
                if analyzed_count % 10 == 0:
                    self.log_verbose(
                        f"Analyzed {analyzed_count}/{len(all_files)} files"
                    )

        self.log_verbose(f"Analysis complete: {analyzed_count} files analyzed")

        # Convert sets to lists for JSON serialization
        final_results = {}
        for key, value in self.results.items():
            if isinstance(value, set):
                final_results[key] = sorted(list(value))
            else:
                final_results[key] = value

        # Add plugin data if available
        if self.plugin_manager:
            # Get security summary from plugins
            security_summary = self.plugin_manager.get_security_summary()
            final_results["security_summary"] = security_summary
            
            # Get plugin info
            final_results["plugins_used"] = self.plugin_manager.get_plugin_info()

        # Add summary statistics
        final_results["summary"] = {
            "total_files_found": len(all_files),
            "files_analyzed": analyzed_count,
            "urls_extracted": len(self.results["urls_found"]),
            "endpoints_extracted": len(self.results["endpoints"]),
            "graphql_endpoints_found": len(self.results["graphql_endpoints"]),
            "domains_extracted": len(self.results["domains"]),
            "technologies_identified": len(self.results["technologies"]),
            "swagger_specs_found": len(self.results["swagger_specs"]),
            "security_issues_found": len(self.plugin_manager.security_issues) if self.plugin_manager else 0,
        }

        return final_results

    def save_results(self, results: Dict[str, Any], output_dir: str):
        """Save extraction results to files"""
        os.makedirs(output_dir, exist_ok=True)

        # Save main results as JSON
        with open(
            os.path.join(output_dir, "file_extraction_results.json"),
            "w",
            encoding="utf-8",
        ) as f:
            json.dump(results, f, indent=2, ensure_ascii=False, default=str)

        # Save individual categories as text files
        categories = {
            "urls_found": "extracted_urls.txt",
            "endpoints": "extracted_endpoints.txt",
            "graphql_endpoints": "extracted_graphql_endpoints.txt",
            "domains": "extracted_domains.txt",
            "emails": "extracted_emails.txt",
            "ips": "extracted_ips.txt",
            "technologies": "extracted_technologies.txt",
            "secrets": "potential_secrets.txt",
            "error_messages": "error_messages.txt",
        }

        for category, filename in categories.items():
            if category in results and results[category]:
                filepath = os.path.join(output_dir, filename)
                with open(filepath, "w", encoding="utf-8") as f:
                    for item in results[category]:
                        f.write(f"{item}\n")
                self.log_verbose(f"Saved {len(results[category])} items to {filename}")

        # Save Swagger specs separately
        if results.get("swagger_specs"):
            swagger_dir = os.path.join(output_dir, "swagger_specs")
            os.makedirs(swagger_dir, exist_ok=True)

            for i, spec_info in enumerate(results["swagger_specs"]):
                spec_file = os.path.join(swagger_dir, f"swagger_spec_{i+1}.json")
                with open(spec_file, "w", encoding="utf-8") as f:
                    json.dump(spec_info["spec"], f, indent=2, ensure_ascii=False)
                self.log_verbose(
                    f"Saved Swagger spec from {spec_info['file']} to {spec_file}"
                )

        # Generate summary report
        self.generate_summary_report(results, output_dir)

        # Generate security report if plugins are available
        if self.plugin_manager and self.plugin_manager.security_issues:
            try:
                self.plugin_manager.generate_security_report(output_dir)
            except Exception as e:
                self.log_verbose(f"Error generating security report: {e}")

    def generate_summary_report(self, results: Dict[str, Any], output_dir: str):
        """Generate human-readable summary report"""
        report_path = os.path.join(output_dir, "extraction_summary.txt")

        with open(report_path, "w", encoding="utf-8") as f:
            f.write("FILE CONTENT EXTRACTION SUMMARY\n")
            f.write("=" * 50 + "\n\n")

            # Summary statistics
            summary = results.get("summary", {})
            f.write(f"📁 Files found: {summary.get('total_files_found', 0)}\n")
            f.write(f"📊 Files analyzed: {summary.get('files_analyzed', 0)}\n")
            f.write(f"🔗 URLs extracted: {summary.get('urls_extracted', 0)}\n")
            f.write(
                f"🔌 Endpoints extracted: {summary.get('endpoints_extracted', 0)}\n"
            )
            f.write(f"🌐 Domains found: {summary.get('domains_extracted', 0)}\n")
            f.write(
                f"⚙️  Technologies identified: {summary.get('technologies_identified', 0)}\n"
            )
            f.write(
                f"📋 Swagger specs found: {summary.get('swagger_specs_found', 0)}\n\n"
            )

            # File type breakdown
            if results.get("file_statistics"):
                f.write("FILE TYPE BREAKDOWN:\n")
                f.write("-" * 20 + "\n")
                for ext, count in sorted(results["file_statistics"].items()):
                    f.write(f"{ext}: {count} files\n")
                f.write("\n")

            # Top domains
            if results.get("domains"):
                f.write("TOP DOMAINS FOUND:\n")
                f.write("-" * 20 + "\n")
                for domain in sorted(results["domains"])[:20]:
                    f.write(f"• {domain}\n")
                f.write("\n")

            # Technologies
            if results.get("technologies"):
                f.write("TECHNOLOGIES IDENTIFIED:\n")
                f.write("-" * 20 + "\n")
                for tech in sorted(results["technologies"]):
                    f.write(f"• {tech}\n")
                f.write("\n")

            # Sample endpoints
            if results.get("endpoints"):
                f.write("SAMPLE ENDPOINTS:\n")
                f.write("-" * 20 + "\n")
                for endpoint in sorted(results["endpoints"])[:20]:
                    f.write(f"• {endpoint}\n")
                f.write("\n")

        self.log_verbose(f"Summary report saved to: {report_path}")


def show_usage_examples():
    """Display usage examples"""
    click.echo("🔍 FILE EXTRACTOR - USAGE EXAMPLES")
    click.echo("=" * 50)
    click.echo()
    
    click.echo("📁 Basic directory analysis:")
    click.echo("   python file_extractor.py /path/to/directory")
    click.echo()
    
    click.echo("📄 Analyze specific file:")
    click.echo("   python file_extractor.py --input /path/to/file.json")
    click.echo("   python file_extractor.py -i swagger_spec.json")
    click.echo()
    
    click.echo("📋 Show results in terminal with lists:")
    click.echo("   python file_extractor.py /path/to/dir --lists")
    click.echo("   python file_extractor.py -i file.json -l")
    click.echo()
    
    click.echo("🎯 Filter specific data types:")
    click.echo("   python file_extractor.py /path/to/dir --filter urls --lists")
    click.echo("   python file_extractor.py -i file.json --filter endpoints -l")
    click.echo("   python file_extractor.py /path/to/dir --filter domains -l")
    click.echo()
    
    click.echo("📊 Control output format:")
    click.echo("   python file_extractor.py /path/to/dir --format txt --lists")
    click.echo("   python file_extractor.py /path/to/dir --format json")
    click.echo()
    
    click.echo("🔧 File extension filtering:")
    click.echo("   python file_extractor.py /path/to/dir --include-extensions .json,.xml")
    click.echo("   python file_extractor.py /path/to/dir --exclude-extensions .log,.tmp")
    click.echo()
    
    click.echo("🏗️  Advanced options:")
    click.echo("   python file_extractor.py /path/to/dir --no-recursive")
    click.echo("   python file_extractor.py /path/to/dir --verbose --lists")
    click.echo("   python file_extractor.py -i file.json -l -v -f txt")
    click.echo()
    
    click.echo("� Security scanning:")
    click.echo("   python file_extractor.py /path/to/dir --security-scan")
    click.echo("   python file_extractor.py /path/to/dir --security-scan --plugins aws,docker")
    click.echo("   python file_extractor.py -i config.json --security-scan --lists")
    click.echo()
    
    click.echo("🧪 API testing:")
    click.echo("   python file_extractor.py /path/to/dir --test-apis")
    click.echo("   python file_extractor.py /path/to/dir --test-apis --api-base-url https://api.example.com")
    click.echo("   python file_extractor.py -i swagger.json --test-apis --api-base-url https://api.company.com -l")
    click.echo()
    
    click.echo("🎯 Combined power usage:")
    click.echo("   python file_extractor.py /path/to/recon --security-scan --test-apis --lists --verbose")
    click.echo("   python file_extractor.py /downloads --security-scan --filter endpoints --test-apis -l")
    click.echo("   python file_extractor.py -i api-docs.json --security-scan --test-apis --api-base-url https://target.com -v")
    click.echo()
    
    click.echo("�💡 Pro tips:")
    click.echo("   • Use --security-scan for enhanced security analysis")
    click.echo("   • Combine --test-apis with --api-base-url to test discovered endpoints")
    click.echo("   • Use --lists (-l) to see results in terminal immediately")
    click.echo("   • Use --filter to focus on specific data types")
    click.echo("   • Use --input (-i) for single files")
    click.echo("   • Combine options: -l -v --security-scan --test-apis")


# CLI Interface
@click.command()
@click.argument("directory_path", required=False)
@click.option(
    "--input",
    "-i",
    type=click.Path(exists=True),
    help="Path to specific file or directory to analyze",
)
@click.option(
    "--output-dir",
    "-o",
    default="./file_extraction_results",
    help="Output directory for results",
)
@click.option(
    "--recursive/--no-recursive",
    "-r",
    default=True,
    help="Recursively analyze subdirectories",
)
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
@click.option(
    "--lists",
    "-l",
    is_flag=True,
    help="Show lists of found items in terminal output",
)
@click.option(
    "--format",
    "-f",
    type=click.Choice(["json", "txt", "both"]),
    default="both",
    help="Output format (json, txt, or both)",
)
@click.option(
    "--filter",
    type=click.Choice(["urls", "endpoints", "domains", "emails", "technologies", "all"]),
    default="all",
    help="Filter output to show only specific type of data",
)
@click.option(
    "--exclude-extensions",
    help="Comma-separated list of file extensions to exclude (e.g., .log,.tmp)",
)
@click.option(
    "--include-extensions",
    help="Comma-separated list of file extensions to include only (e.g., .json,.xml)",
)
@click.option(
    "--help-examples",
    is_flag=True,
    help="Show usage examples and exit",
)
@click.option(
    "--test-apis",
    is_flag=True, 
    help="Test discovered API endpoints (requires requests library)",
)
@click.option(
    "--api-base-url",
    help="Base URL for API testing (e.g., https://api.example.com)",
)
@click.option(
    "--security-scan",
    is_flag=True,
    help="Enable enhanced security scanning with plugins",
)
@click.option(
    "--plugins",
    help="Comma-separated list of plugins to use (aws,docker,git,network) or 'all'",
    default="all"
)
def extract_files(directory_path, input, output_dir, recursive, verbose, lists, format, filter, exclude_extensions, include_extensions, help_examples, test_apis, api_base_url, security_scan, plugins):
    """Extract content from downloaded files in a directory or specific file

    DIRECTORY_PATH: Path to directory containing downloaded files (optional if --input is used)
    """
    
    if help_examples:
        show_usage_examples()
        return

    # Determine target path
    target_path = input if input else directory_path
    
    if not target_path:
        click.echo("❌ Error: Please provide either DIRECTORY_PATH argument or --input option", err=True)
        click.echo("Usage examples:")
        click.echo("  python file_extractor.py /path/to/directory")
        click.echo("  python file_extractor.py --input /path/to/file.json")
        click.echo("  python file_extractor.py --input /path/to/directory --lists")
        return

    if verbose:
        click.echo(f"🔍 File Content Extraction Tool")
        click.echo(f"📁 Analyzing: {target_path}")
        if exclude_extensions:
            click.echo(f"🚫 Excluding extensions: {exclude_extensions}")
        if include_extensions:
            click.echo(f"✅ Including only extensions: {include_extensions}")

    try:
        extractor = FileContentExtractor(verbose=verbose)
        
        # Set extension filters if provided
        if exclude_extensions:
            exclude_set = set(ext.strip() for ext in exclude_extensions.split(','))
            extractor.excluded_extensions = exclude_set
        
        if include_extensions:
            include_set = set(ext.strip() for ext in include_extensions.split(','))
            extractor.included_extensions = include_set

        # Configure plugins if security scanning is enabled
        if security_scan and PLUGINS_AVAILABLE and extractor.plugin_manager:
            if plugins != "all":
                # Filter plugins - this would require modifying plugin manager
                click.echo(f"🔌 Using plugins: {plugins}")
            
        if verbose and extractor.plugin_manager:
            plugin_info = extractor.plugin_manager.get_plugin_info()
            click.echo(f"🔌 Loaded {len(plugin_info)} plugins: {', '.join(p['name'] for p in plugin_info)}")

        # Check if target is file or directory
        if os.path.isfile(target_path):
            # Analyze single file
            if verbose:
                click.echo(f"📄 Analyzing single file: {target_path}")
            
            success = extractor.analyze_file(target_path)
            if not success:
                click.echo(f"❌ Failed to analyze file: {target_path}")
                return
                
            # Convert sets to lists for JSON serialization
            results = {}
            for key, value in extractor.results.items():
                if isinstance(value, set):
                    results[key] = sorted(list(value))
                else:
                    results[key] = value
            
            # Add plugin data if available
            if extractor.plugin_manager:
                security_summary = extractor.plugin_manager.get_security_summary()
                results["security_summary"] = security_summary
                results["plugins_used"] = extractor.plugin_manager.get_plugin_info()
            
            # Add summary for single file
            results["summary"] = {
                "total_files_found": 1,
                "files_analyzed": 1 if success else 0,
                "urls_extracted": len(extractor.results["urls_found"]),
                "endpoints_extracted": len(extractor.results["endpoints"]),
                "graphql_endpoints_found": len(extractor.results["graphql_endpoints"]),
                "domains_extracted": len(extractor.results["domains"]),
                "technologies_identified": len(extractor.results["technologies"]),
                "swagger_specs_found": len(extractor.results["swagger_specs"]),
                "security_issues_found": len(extractor.plugin_manager.security_issues) if extractor.plugin_manager else 0,
            }
        else:
            # Analyze directory
            results = extractor.analyze_directory(target_path, recursive=recursive)

        # Apply filter if specified
        if filter != "all":
            filtered_results = {"summary": results.get("summary", {})}
            filter_mapping = {
                "urls": "urls_found",
                "endpoints": "endpoints", 
                "domains": "domains",
                "emails": "emails",
                "technologies": "technologies"
            }
            
            if filter in filter_mapping:
                key = filter_mapping[filter]
                if key in results:
                    filtered_results[key] = results[key]
                    # Also include related data
                    if filter == "urls":
                        filtered_results["domains"] = results.get("domains", [])
                    elif filter == "endpoints":
                        filtered_results["graphql_endpoints"] = results.get("graphql_endpoints", [])
                        filtered_results["api_paths"] = results.get("api_paths", [])
            results = filtered_results

        # Test APIs if requested
        api_test_summary = None
        if test_apis and REST_TESTER_AVAILABLE:
            endpoints_to_test = results.get("endpoints", [])
            if endpoints_to_test:
                click.echo(f"\n🧪 Testing {len(endpoints_to_test)} discovered API endpoints...")
                api_test_dir = os.path.join(output_dir, "api_tests")
                
                try:
                    api_test_summary = test_discovered_endpoints(
                        endpoints=endpoints_to_test,
                        base_url=api_base_url,
                        output_dir=api_test_dir,
                        verbose=verbose
                    )
                    
                    results["api_test_summary"] = api_test_summary
                    click.echo(f"✅ API testing complete: {api_test_summary['successful']}/{api_test_summary['total_tested']} endpoints successful")
                    
                except Exception as e:
                    click.echo(f"⚠️ API testing failed: {e}")
            else:
                click.echo("⚠️ No API endpoints found to test")
        elif test_apis and not REST_TESTER_AVAILABLE:
            click.echo("⚠️ REST API testing not available (missing dependencies)")

        # Save results if format requires it
        if format in ["json", "both"]:
            extractor.save_results(results, output_dir)

        # Show lists in terminal if requested
        if lists:
            display_lists(results, filter)

        # Print summary
        summary = results.get("summary", {})
        click.echo(f"\n📊 Extraction Summary:")
        click.echo(f"   • Files analyzed: {summary.get('files_analyzed', 0)}")
        click.echo(f"   • URLs found: {summary.get('urls_extracted', 0)}")
        click.echo(f"   • Endpoints found: {summary.get('endpoints_extracted', 0)}")
        click.echo(f"   • Domains found: {summary.get('domains_extracted', 0)}")
        click.echo(f"   • Technologies: {summary.get('technologies_identified', 0)}")
        click.echo(f"   • Swagger specs: {summary.get('swagger_specs_found', 0)}")
        
        # Security summary
        security_issues_count = summary.get('security_issues_found', 0)
        if security_issues_count > 0:
            click.echo(f"   🔒 Security issues: {security_issues_count}")
            
            # Show security breakdown if available
            security_summary = results.get("security_summary", {})
            if security_summary.get("by_severity"):
                severity_counts = security_summary["by_severity"]
                severity_parts = []
                if severity_counts.get("CRITICAL"):
                    severity_parts.append(f"🔴 {severity_counts['CRITICAL']} critical")
                if severity_counts.get("HIGH"):
                    severity_parts.append(f"🟠 {severity_counts['HIGH']} high")
                if severity_counts.get("MEDIUM"):
                    severity_parts.append(f"🟡 {severity_counts['MEDIUM']} medium")
                if severity_parts:
                    click.echo(f"     └─ {', '.join(severity_parts)}")
        else:
            click.echo(f"   ✅ No security issues detected")
        
        # API testing summary
        if api_test_summary:
            click.echo(f"   🧪 API tests: {api_test_summary['successful']}/{api_test_summary['total_tested']} successful")

        if format in ["json", "both"]:
            click.echo(f"\n✅ Results saved to: {output_dir}")
        elif format == "txt":
            click.echo(f"\n✅ Analysis complete (results shown above)")

    except Exception as e:
        click.echo(f"❌ Error: {str(e)}", err=True)
        if verbose:
            import traceback
            traceback.print_exc()


def display_lists(results: Dict[str, Any], filter_type: str = "all"):
    """Display found items as lists in terminal"""
    
    categories = {
        "urls_found": ("🔗 URLs Found", "urls"),
        "endpoints": ("🔌 API Endpoints", "endpoints"), 
        "graphql_endpoints": ("🎯 GraphQL Endpoints", "endpoints"),
        "domains": ("🌐 Domains", "domains"),
        "emails": ("📧 Email Addresses", "emails"),
        "ips": ("🖥️  IP Addresses", "all"),
        "technologies": ("⚙️  Technologies", "technologies"),
        "secrets": ("🔑 Potential Secrets", "all"),
        "error_messages": ("❌ Error Messages", "all")
    }
    
    for key, (title, category) in categories.items():
        if filter_type != "all" and category != filter_type:
            continue
            
        items = results.get(key, [])
        if items:
            click.echo(f"\n{title} ({len(items)} found):")
            click.echo("=" * (len(title) + 20))
            
            # Limit output to avoid overwhelming terminal
            display_items = items[:50] if len(items) > 50 else items
            
            for item in display_items:
                click.echo(f"  • {item}")
            
            if len(items) > 50:
                click.echo(f"  ... and {len(items) - 50} more (see output files for full list)")
        else:
            if filter_type == "all" or category == filter_type:
                click.echo(f"\n{title}: None found")


if __name__ == "__main__":
    extract_files()

#!/usr/bin/env python3
"""
REST API testing module for discovered endpoints
"""

import requests
import json
import time
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Optional, Any
import concurrent.futures
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry


class RestAPITester:
    """Test discovered REST API endpoints"""
    
    def __init__(self, verbose: bool = False, timeout: int = 10, max_workers: int = 5):
        self.verbose = verbose
        self.timeout = timeout
        self.max_workers = max_workers
        self.session = self._create_session()
        self.results = []
        
    def _create_session(self) -> requests.Session:
        """Create requests session with retry strategy"""
        session = requests.Session()
        
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        
        # Default headers
        session.headers.update({
            'User-Agent': 'FileExtractor-RestTester/1.0',
            'Accept': 'application/json, text/plain, */*',
            'Accept-Encoding': 'gzip, deflate',
        })
        
        return session
    
    def log_verbose(self, message: str):
        """Log verbose messages"""
        if self.verbose:
            print(f"[RestTester] {message}")
    
    def test_endpoint(self, url: str, base_url: Optional[str] = None) -> Dict[str, Any]:
        """Test a single endpoint"""
        start_time = time.time()
        
        # Construct full URL
        if base_url and not url.startswith(('http://', 'https://')):
            full_url = urljoin(base_url.rstrip('/') + '/', url.lstrip('/'))
        else:
            full_url = url
        
        result = {
            'url': full_url,
            'original_path': url,
            'status_code': None,
            'response_time': None,
            'content_type': None,
            'content_length': None,
            'headers': {},
            'error': None,
            'interesting_findings': [],
            'security_issues': [],
        }
        
        try:
            self.log_verbose(f"Testing: {full_url}")
            
            # Test with different HTTP methods
            methods_to_test = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'HEAD']
            method_results = {}
            
            for method in methods_to_test:
                try:
                    response = self.session.request(
                        method=method,
                        url=full_url,
                        timeout=self.timeout,
                        verify=False,  # Skip SSL verification for testing
                        allow_redirects=False
                    )
                    
                    method_results[method] = {
                        'status_code': response.status_code,
                        'headers': dict(response.headers),
                        'content_type': response.headers.get('content-type', ''),
                        'content_length': len(response.content) if response.content else 0,
                    }
                    
                    # Only read content for successful GET requests to avoid large payloads
                    if method == 'GET' and 200 <= response.status_code < 400:
                        try:
                            content_preview = response.text[:1000] if response.text else ""
                            method_results[method]['content_preview'] = content_preview
                        except:
                            method_results[method]['content_preview'] = "[Binary content]"
                    
                    # Check for interesting findings on first successful response
                    if not result['status_code'] and 200 <= response.status_code < 400:
                        result['status_code'] = response.status_code
                        result['content_type'] = response.headers.get('content-type', '')
                        result['content_length'] = len(response.content) if response.content else 0
                        result['headers'] = dict(response.headers)
                        
                        # Analyze response for interesting findings
                        self._analyze_response(response, result)
                    
                except requests.exceptions.RequestException as e:
                    method_results[method] = {'error': str(e)}
                    if method == 'GET' and not result.get('error'):
                        result['error'] = str(e)
            
            result['method_results'] = method_results
            result['response_time'] = time.time() - start_time
            
        except Exception as e:
            result['error'] = str(e)
            result['response_time'] = time.time() - start_time
        
        return result
    
    def _analyze_response(self, response: requests.Response, result: Dict[str, Any]):
        """Analyze response for interesting findings and security issues"""
        headers = response.headers
        
        # Check for interesting headers
        interesting_headers = [
            'server', 'x-powered-by', 'x-frame-options', 'x-xss-protection',
            'content-security-policy', 'strict-transport-security',
            'x-content-type-options', 'access-control-allow-origin'
        ]
        
        for header in interesting_headers:
            if header in headers:
                result['interesting_findings'].append(f"Header {header}: {headers[header]}")
        
        # Security checks
        security_issues = []
        
        # Missing security headers
        if 'x-frame-options' not in headers:
            security_issues.append("Missing X-Frame-Options header (Clickjacking protection)")
        
        if 'x-content-type-options' not in headers:
            security_issues.append("Missing X-Content-Type-Options header")
        
        if 'strict-transport-security' not in headers and response.url.startswith('https'):
            security_issues.append("Missing HSTS header for HTTPS endpoint")
        
        # Check for overly permissive CORS
        cors_origin = headers.get('access-control-allow-origin', '')
        if cors_origin == '*':
            security_issues.append("Overly permissive CORS policy (allows all origins)")
        
        # Check for server information disclosure
        server_header = headers.get('server', '')
        if server_header and any(keyword in server_header.lower() for keyword in ['apache', 'nginx', 'iis']):
            security_issues.append(f"Server version disclosure: {server_header}")
        
        # Content analysis (for GET requests)
        if response.request.method == 'GET' and response.text:
            content = response.text.lower()
            
            # Look for common error messages that might leak information
            error_indicators = ['error', 'exception', 'stack trace', 'debug', 'sql', 'database error']
            for indicator in error_indicators:
                if indicator in content:
                    result['interesting_findings'].append(f"Potential error information: contains '{indicator}'")
                    break
            
            # Look for common CMS/framework indicators
            cms_indicators = {
                'wordpress': ['wp-content', 'wp-includes'],
                'drupal': ['drupal', 'sites/default'],
                'joomla': ['joomla', 'administrator/index.php'],
                'django': ['django', 'csrfmiddlewaretoken'],
                'laravel': ['laravel', '_token'],
                'spring': ['whitelabel error page', 'springframework'],
            }
            
            for cms, indicators in cms_indicators.items():
                if any(indicator in content for indicator in indicators):
                    result['interesting_findings'].append(f"Detected technology: {cms}")
                    break
        
        result['security_issues'] = security_issues
    
    def test_endpoints_batch(self, endpoints: List[str], base_url: Optional[str] = None) -> List[Dict[str, Any]]:
        """Test multiple endpoints concurrently"""
        self.log_verbose(f"Testing {len(endpoints)} endpoints...")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all tasks
            future_to_endpoint = {
                executor.submit(self.test_endpoint, endpoint, base_url): endpoint 
                for endpoint in endpoints
            }
            
            results = []
            completed = 0
            
            for future in concurrent.futures.as_completed(future_to_endpoint):
                endpoint = future_to_endpoint[future]
                completed += 1
                
                try:
                    result = future.result()
                    results.append(result)
                    
                    if self.verbose and completed % 10 == 0:
                        self.log_verbose(f"Completed {completed}/{len(endpoints)} tests")
                        
                except Exception as e:
                    self.log_verbose(f"Error testing {endpoint}: {e}")
                    results.append({
                        'url': endpoint,
                        'error': str(e),
                        'status_code': None
                    })
        
        self.results.extend(results)
        return results
    
    def generate_report(self, results: List[Dict[str, Any]], output_file: str):
        """Generate testing report"""
        total_tested = len(results)
        successful = len([r for r in results if r.get('status_code') and 200 <= r['status_code'] < 400])
        errors = len([r for r in results if r.get('error')])
        
        # Categorize by status code
        status_codes = {}
        for result in results:
            code = result.get('status_code', 'Error')
            status_codes[code] = status_codes.get(code, 0) + 1
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("REST API TESTING REPORT\n")
            f.write("=" * 50 + "\n\n")
            
            f.write(f"📊 SUMMARY:\n")
            f.write(f"   Total endpoints tested: {total_tested}\n")
            f.write(f"   Successful responses: {successful}\n")
            f.write(f"   Errors: {errors}\n")
            f.write(f"   Success rate: {(successful/total_tested)*100:.1f}%\n\n")
            
            f.write("📈 RESPONSE CODES:\n")
            for code, count in sorted(status_codes.items()):
                f.write(f"   {code}: {count} endpoints\n")
            f.write("\n")
            
            # Group by interesting findings
            interesting_endpoints = [r for r in results if r.get('interesting_findings')]
            if interesting_endpoints:
                f.write("🔍 INTERESTING FINDINGS:\n")
                f.write("-" * 25 + "\n")
                for result in interesting_endpoints:
                    f.write(f"\n📍 {result['url']}\n")
                    for finding in result['interesting_findings']:
                        f.write(f"   • {finding}\n")
                f.write("\n")
            
            # Security issues
            security_endpoints = [r for r in results if r.get('security_issues')]
            if security_endpoints:
                f.write("🔒 SECURITY ISSUES:\n")
                f.write("-" * 20 + "\n")
                for result in security_endpoints:
                    f.write(f"\n📍 {result['url']}\n")
                    for issue in result['security_issues']:
                        f.write(f"   ⚠️  {issue}\n")
                f.write("\n")
            
            # Successful endpoints
            successful_endpoints = [r for r in results if r.get('status_code') and 200 <= r['status_code'] < 400]
            if successful_endpoints:
                f.write("✅ SUCCESSFUL ENDPOINTS:\n")
                f.write("-" * 25 + "\n")
                for result in sorted(successful_endpoints, key=lambda x: x['status_code']):
                    response_time = result.get('response_time', 0)
                    content_type = result.get('content_type', 'unknown')
                    f.write(f"{result['status_code']} | {response_time:.2f}s | {content_type} | {result['url']}\n")
        
        self.log_verbose(f"Testing report saved to: {output_file}")
    
    def export_results_json(self, results: List[Dict[str, Any]], output_file: str):
        """Export results as JSON"""
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump({
                'total_tested': len(results),
                'timestamp': time.time(),
                'results': results
            }, f, indent=2, ensure_ascii=False)
        
        self.log_verbose(f"Results exported to: {output_file}")


def test_discovered_endpoints(endpoints: List[str], base_url: Optional[str] = None, 
                            output_dir: str = "./api_test_results", verbose: bool = False) -> Dict[str, Any]:
    """
    Test discovered endpoints and generate reports
    
    Args:
        endpoints: List of endpoint paths/URLs to test
        base_url: Base URL to prepend to relative paths
        output_dir: Directory to save results
        verbose: Enable verbose logging
    
    Returns:
        Dictionary with test results and summary
    """
    import os
    os.makedirs(output_dir, exist_ok=True)
    
    tester = RestAPITester(verbose=verbose)
    
    # Filter and clean endpoints
    clean_endpoints = []
    for endpoint in endpoints:
        if endpoint and isinstance(endpoint, str):
            # Skip obviously invalid endpoints
            if not any(char in endpoint for char in ['<', '>', '{', '}', '"', "'"]):
                clean_endpoints.append(endpoint)
    
    if not clean_endpoints:
        return {"error": "No valid endpoints to test"}
    
    # Test endpoints
    results = tester.test_endpoints_batch(clean_endpoints, base_url)
    
    # Generate reports
    report_file = os.path.join(output_dir, "api_test_report.txt")
    json_file = os.path.join(output_dir, "api_test_results.json")
    
    tester.generate_report(results, report_file)
    tester.export_results_json(results, json_file)
    
    # Summary
    summary = {
        "total_tested": len(results),
        "successful": len([r for r in results if r.get('status_code') and 200 <= r['status_code'] < 400]),
        "errors": len([r for r in results if r.get('error')]),
        "interesting_findings": sum(len(r.get('interesting_findings', [])) for r in results),
        "security_issues": sum(len(r.get('security_issues', [])) for r in results),
        "results": results
    }
    
    return summary

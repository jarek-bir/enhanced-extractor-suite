# Enhanced File Extractor Suite 🚀

Advanced OSINT tool for extracting sensitive data, API endpoints, and intelligence from files and URLs.

## Features ✨

- **Multi-source Intelligence**: Integration with Swagger reconnaissance, FOFA, Shodan, Netlas
- **Advanced Pattern Detection**: 300+ detection patterns for credentials, tokens, secrets
- **Live API Testing**: Automated endpoint discovery and testing
- **ANSI Cleaning**: Removes color codes for clean data processing
- **Plugin System**: Extensible architecture with AWS, Docker, Git, Network plugins
- **Smart URL Handling**: Intelligent URL validation and categorization
- **REST API Testing**: Comprehensive API endpoint analysis

## Core Components 🔧

- `file_extractor.py` - Main extraction engine
- `enhanced_file_extractor/` - Core enhanced extractor module
- `rest_tester.py` - API endpoint testing
- `batch_processor.py` - Batch processing capabilities
- `plugins/` - Extensible plugin system

## Quick Start 🏃‍♂️

```bash
# Basic extraction from file
python file_extractor.py --input file.txt --output-dir results

# Advanced extraction with security scan
python file_extractor.py --input urls.txt --output-dir results --security-scan --test-apis

# Batch processing
python batch_processor.py --directory /path/to/files
```

## Integration with OSINT Pipeline 🔗

Perfect companion for:
- Swagger reconnaissance results
- Uncover multi-engine searches
- FOFA/Shodan/Netlas data
- Bug bounty reconnaissance

## Security & Privacy 🔒

- No data transmission
- Local processing only
- Comprehensive secret detection
- Safe API testing with rate limiting

## Latest Improvements 🆕

- ✅ ANSI escape code cleaning
- ✅ Smart URL categorization  
- ✅ Enhanced pattern detection
- ✅ Organized workspace structure

Built with ❤️ for the OSINT community

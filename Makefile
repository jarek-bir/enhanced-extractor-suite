# Makefile for File Content Extractor

.PHONY: help install test demo clean lint format setup examples

# Default target
help:
	@echo "🔍 File Content Extractor - Available Commands"
	@echo "=============================================="
	@echo ""
	@echo "📦 Setup & Installation:"
	@echo "  make install    - Install dependencies"
	@echo "  make setup      - Setup development environment"
	@echo ""
	@echo "🧪 Testing & Demo:"
	@echo "  make test       - Run basic tests"
	@echo "  make demo       - Run demo on test files"
	@echo "  make examples   - Show usage examples"
	@echo ""
	@echo "🔧 Development:"
	@echo "  make lint       - Check code quality"
	@echo "  make format     - Format code"
	@echo "  make clean      - Clean up generated files"
	@echo ""
	@echo "🚀 Quick Start:"
	@echo "  make install && make demo"

# Install dependencies
install:
	@echo "📦 Installing dependencies..."
	pip install -r requirements.txt
	@echo "✅ Dependencies installed!"

# Setup development environment
setup: install
	@echo "🔧 Setting up development environment..."
	chmod +x examples.sh
	chmod +x batch_processor.py
	@echo "✅ Development environment ready!"

# Run basic tests on test files
test:
	@echo "🧪 Running basic tests..."
	python file_extractor.py --input test_file.json --lists --verbose
	@echo "✅ Basic tests completed!"

# Run comprehensive demo
demo:
	@echo "🎬 Running comprehensive demo..."
	@echo ""
	@echo "🔍 1. Basic analysis of test files:"
	python file_extractor.py . --lists --format txt
	@echo ""
	@echo "🔒 2. Security scan of config file:"
	python file_extractor.py --input config.cfg --security-scan --lists
	@echo ""
	@echo "📄 3. JSON analysis with API testing:"
	python file_extractor.py --input test_file.json --security-scan --test-apis --lists
	@echo ""
	@echo "✅ Demo completed! Check ./file_extraction_results/ for detailed output"

# Show usage examples
examples:
	@bash examples.sh

# Clean up generated files
clean:
	@echo "🧹 Cleaning up..."
	rm -rf file_extraction_results/
	rm -rf batch_results/
	rm -rf api_test_results/
	rm -rf __pycache__/
	rm -rf plugins/__pycache__/
	rm -f *.pyc
	rm -f plugins/*.pyc
	rm -f batch_report.json
	@echo "✅ Cleanup completed!"

# Code quality checks
lint:
	@echo "🔍 Checking code quality..."
	@if command -v flake8 >/dev/null 2>&1; then \
		flake8 file_extractor.py --max-line-length=120 --ignore=E501,W503; \
		flake8 rest_tester.py --max-line-length=120 --ignore=E501,W503; \
		flake8 batch_processor.py --max-line-length=120 --ignore=E501,W503; \
		flake8 plugins/ --max-line-length=120 --ignore=E501,W503; \
	else \
		echo "⚠️  flake8 not installed. Run: pip install flake8"; \
	fi
	@echo "✅ Code quality check completed!"

# Format code
format:
	@echo "✨ Formatting code..."
	@if command -v black >/dev/null 2>&1; then \
		black file_extractor.py --line-length=120; \
		black rest_tester.py --line-length=120; \
		black batch_processor.py --line-length=120; \
		black plugins/ --line-length=120; \
	else \
		echo "⚠️  black not installed. Run: pip install black"; \
	fi
	@echo "✅ Code formatting completed!"

# Advanced demo with all features
demo-advanced:
	@echo "🚀 Running advanced demo with all features..."
	@echo ""
	@echo "🔒 Security scan with all plugins:"
	python file_extractor.py . --security-scan --plugins all --lists --verbose
	@echo ""
	@echo "🧪 API testing demo:"
	python file_extractor.py --input test_file.json --test-apis --api-base-url https://httpbin.org --lists --verbose
	@echo ""
	@echo "📦 Batch processing demo:"
	python batch_processor.py test_file.json config.cfg --security-scan --verbose
	@echo ""
	@echo "✅ Advanced demo completed!"

# Quick security audit
security-audit:
	@echo "🔒 Running security audit on current directory..."
	python file_extractor.py . --security-scan --plugins all --filter all --lists --verbose
	@echo "✅ Security audit completed!"

# Performance test with large directory
perf-test:
	@echo "⚡ Running performance test..."
	@mkdir -p test_data
	@for i in {1..100}; do cp test_file.json test_data/test_$$i.json; done
	time python file_extractor.py test_data --security-scan --verbose
	@rm -rf test_data
	@echo "✅ Performance test completed!"

# Show file structure
structure:
	@echo "📁 Project Structure:"
	@echo "===================="
	@find . -type f -name "*.py" -o -name "*.md" -o -name "*.txt" -o -name "*.json" -o -name "*.cfg" -o -name "*.ini" -o -name "*.sh" | grep -v __pycache__ | sort

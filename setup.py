#!/usr/bin/env python3
"""Setup script for Enhanced File Extractor Suite."""

from setuptools import setup, find_packages
import os

# Read the README file for long description
with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

# Read requirements from requirements.txt if it exists
requirements = []
if os.path.exists("requirements.txt"):
    with open("requirements.txt", "r", encoding="utf-8") as fh:
        requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]
else:
    # Default requirements
    requirements = [
        "httpx>=0.24.0",
        "click>=8.0.0",
        "pyyaml>=6.0",
        "beautifulsoup4>=4.9.0",
        "lxml>=4.6.0",
        "requests>=2.25.0"
    ]

setup(
    name="enhanced-file-extractor",
    version="2.0.0",
    author="Jarek Bir",
    author_email="jarek@example.com",
    description="Professional-grade file extraction and security analysis toolkit with advanced URL probing capabilities",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/jarek-bir/enhanced-file-extractor",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries :: Python Modules",
        "Topic :: System :: Systems Administration",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.6",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.6",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "enhanced-extractor=enhanced_file_extractor.cli:main",
            "file-extractor=enhanced_file_extractor.cli:main",
            "url-prober=enhanced_file_extractor.url_prober_v2:main",
        ],
    },
    package_data={
        "enhanced_file_extractor": [
            "plugins/*.py",
            "config/*.cfg",
            "*.cfg",
        ],
    },
    include_package_data=True,
    zip_safe=False,
    keywords="security, extraction, reconnaissance, url-probing, file-analysis, penetration-testing",
    project_urls={
        "Bug Reports": "https://github.com/jarek-bir/enhanced-file-extractor/issues",
        "Source": "https://github.com/jarek-bir/enhanced-file-extractor",
        "Documentation": "https://github.com/jarek-bir/enhanced-file-extractor/wiki",
    },
)

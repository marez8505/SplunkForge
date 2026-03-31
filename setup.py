"""Setup configuration for SplunkForge."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="splunkforge",
    version="1.0.0",
    author="marez8505",
    author_email="marez8505@github.com",
    description="A Splunk-focused SIEM security event simulator and SPL detection rule library",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/marez8505/SplunkForge",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "splunkforge=splunkforge.main:main",
        ],
    },
    include_package_data=True,
    package_data={
        "splunkforge": ["detection/rules/*.yml"],
    },
)

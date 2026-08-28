from setuptools import setup, find_packages

setup(
    name="emre-tool-privcheck",
    version="1.0.0",
    description="Local privilege escalation audit tool (read-only) - Developed by Emre Tool",
    author="Emre Tool",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "emre-tool-privcheck=emre_tool_privcheck.privcheck:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Operating System :: POSIX :: Linux",
        "Topic :: Security",
    ],
)

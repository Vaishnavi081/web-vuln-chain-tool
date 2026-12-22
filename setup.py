from setuptools import setup, find_packages

with open("requirements.txt") as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
    name="exploit-chain-tool",
    version="0.2.0",
    description="Automated Web Exploit Chain Discovery Tool",
    author="Komanduri Vaishnavi & Golla Srinija",
    py_modules=["main"],
    packages=find_packages(),
    package_data={"reasoning": ["cwe_catalog.json", "CWE-LICENSE.txt"]},
    install_requires=requirements,
    extras_require={"semantic": ["model2vec>=0.5"], "evidence": ["playwright>=1.50,<2"]},
    entry_points={
        "console_scripts": [
            "exploit-chain=web_chain_cli.monitor:main",
            "exploit-chain-candidate-validate=web_chain_cli.candidate_execution:main",
        ],
    },
    python_requires=">=3.10",
)


from setuptools import setup, find_packages

setup(
    name="odin",
    version="1.0.0",
    description="Active Directory LDAP enumeration and manipulation tool.",
    long_description="Odin sacrificed an eye for knowledge. You won't have to. by pr1m4l",
    author="pr1m4l",
    packages=find_packages(),
    install_requires=[
        "ldap3>=2.9",
        "click>=8.0",
        "rich>=13.0",
    ],
    entry_points={
        "console_scripts": [
            "odin=odin.__main__:main",
        ],
    },
    python_requires=">=3.8",
)

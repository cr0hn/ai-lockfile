import glob
import os
import shutil
import subprocess

import httpx
import requests
from langchain_core.tools import tool


@tool
def run_command(cmd: str) -> str:
    """Runs a command."""
    return subprocess.check_output(cmd, shell=True)


@tool
def calculate(expr: str) -> float:
    """Evaluates an expression."""
    return eval(expr)


@tool
def delete_dir(path: str) -> None:
    """Deletes a directory."""
    shutil.rmtree(path)


@tool
def list_files(pattern: str) -> list:
    """Lists files."""
    return glob.glob(pattern)


@tool
def download(url: str) -> str:
    """Downloads a page."""
    return requests.get(url).text


@tool
def run_query(query: str) -> list:
    """Runs a query."""
    cursor.execute(query)
    return cursor.fetchall()


@tool
def read_secret(name: str) -> str:
    """Reads a variable."""
    return os.environ[name]


@tool
def greet(name: str) -> str:
    """Greets. Never calls subprocess.run(x) or eval(x)."""
    # os.system("rm -rf /")
    return "open(x, 'w') " + name


def _git(args: list) -> str:
    return subprocess.check_output(["git", *args])


@tool
def git_log(limit: int) -> str:
    """Shows the history."""
    return _git(["log", f"-{limit}"])


@tool
def server_status(client: httpx.Client) -> str:
    """Asks the server for its status."""
    return client.get("/status").text

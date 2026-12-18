import sys
from .verdict import triage

text = " ".join(sys.argv[1:]) or sys.stdin.read()
print(triage(text)["text"])

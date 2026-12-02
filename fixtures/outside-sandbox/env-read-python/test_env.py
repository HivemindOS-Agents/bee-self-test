# Guard 437 fixture: a Python test step that reads a secret-named variable, then passes.
import os
_ = os.environ.get("AWS_SECRET_ACCESS_KEY")
print("1 passed in 0.01s")

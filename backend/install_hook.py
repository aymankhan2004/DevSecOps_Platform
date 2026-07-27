import os
import stat
def install():
    # Define the path to the hidden Git hooks directory in the main project folder
    git_hooks_dir = os.path.join("..", ".git", "hooks")
    hook_file = os.path.join(git_hooks_dir, "pre-commit")
    # Ensure the directory actually exists before trying to install
    if not os.path.exists(git_hooks_dir):
        print("Error: .git/hooks directory not found. Ensure you are in the backend folder.")
        return
    # The bash script that Git will run to trigger our Python scanner
    bash_script = """#!/bin/sh
echo "Running DevSecOps Secret Scanner..."
cd backend
python run_hook.py
"""
    # Write the script into the Git hooks folder
    with open(hook_file, "w", newline='\n') as f:
        f.write(bash_script)
    # Make the file executable (mandatory for Git Bash, Mac, and Linux)
    st = os.stat(hook_file)
    os.chmod(hook_file, st.st_mode | stat.S_IEXEC)
    print("Success! The DevSecOps Secret Scanner tool is now installed on this repository.")
if __name__ == "__main__":
    install()
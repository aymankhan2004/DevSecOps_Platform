# Import subprocess to run terminal commands from within Python
import subprocess
# Import sys to send exit codes back to Git
import sys
# Import our scanning logic
from scanner import scan_for_secrets

def check_staged_files():
    # Run a git command to get a list of all files currently staged for commit (Added, Copied, Modified, Renamed)
    result = subprocess.run(
        ['git', 'diff', '--cached', '--name-only', '--diff-filter=ACMR'], 
        capture_output=True, text=True
    )
    
    # Split the terminal output into a list of file paths
    staged_files = result.stdout.strip().split('\n')
    threats_found = False
    
    for file_path in staged_files:
        if not file_path:
            continue
            
        try:
            # Open and read the contents of the file you are trying to commit
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                
            # Run the contents through our upgraded scanner
            secrets = scan_for_secrets(content)
            
            # If the list is not empty, threats exist
            if secrets:
                threats_found = True
                print(f"\n[BLOCKED] Secrets detected in file: {file_path}")
                # Print the masked details to the terminal
                for secret in secrets:
                    print(f" - Type: {secret['type']} | Masked Value: {secret['masked_value']}")
                    
        except Exception:
            # Ignore binary files or images that cannot be read as text
            pass
            
    # If any threats were found in any file, abort the process
    if threats_found:
        print("\nCommit Aborted. Please remove the credentials before pushing to version control.\n")
        # sys.exit(1) sends an error code to Git. Git interprets a '1' as a strict command to cancel the commit.
        sys.exit(1)
        
    # sys.exit(0) sends a success code to Git. The commit will proceed normally.
    sys.exit(0)

if __name__ == "__main__":
    check_staged_files()
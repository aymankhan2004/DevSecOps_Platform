# Import the regular expressions module to search for specific text patterns
import re
# Define a function named 'scan_for_secrets' that takes a string of text as input
def scan_for_secrets(code_text):
    # Create an empty list to store any security vulnerabilities we detect
    found_secrets = []
    # A dictionary mapping threat types to their specific Regular Expression patterns
    patterns = {
        # Matches generic assignments like password="123" or api_key='abc'
        "Generic_Secret": r'(?i)(password|api_key|secret|token)\s*=\s*["\']([^"\']+)["\']',
        # Matches strict 20-character AWS Access Key IDs that always start with AKIA
        "AWS_Access_Key": r'(AKIA[0-9A-Z]{16})',
        # Matches 40-character GitHub Personal Access Tokens
        "GitHub_Token": r'(ghp_[a-zA-Z0-9]{36})',
        # Matches MongoDB and PostgreSQL connection strings
        "Database_URI": r'(mongodb(?:\+srv)?:\/\/[^\s]+|postgres:\/\/[^\s]+)'
    }
    # Loop through our dictionary of threat patterns
    for threat_type, pattern_string in patterns.items():
        # Compile the regex pattern and find all matches in the text
        regex = re.compile(pattern_string)
        matches = regex.findall(code_text)
        for match in matches:
            # The Generic_Secret regex captures two groups (the word, and the value). 
            # We check if the match is a tuple and extract just the value.
            if isinstance(match, tuple):
                value = match[1]
            else:
                value = match
            # Mask the value, keeping only the first 2 characters to prevent logging the actual secret
            masked = value[:2] + "****"
            # Append the threat data to our list
            found_secrets.append({"type": threat_type, "masked_value": masked})    
    # Return the list of detected secrets
    return found_secrets
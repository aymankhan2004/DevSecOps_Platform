import pytest # it automatically finds file starting with 'test_' & run them, provide simple assert statement to check whether code behaves properly & generate detailed colored reports of where & what failed 
import hashlib #Used to securely hash user passwords before storing them in db
import os
# test environment setup
def setup_dummy_file():
    filepath = "dummy_test.txt"
    with open(filepath, "w") as f:
        f.write("secure configuration data")
    return filepath
# verify cryptographic integrity logic
def test_file_hash_generator():
    from main import get_file_hash
    filepath = setup_dummy_file()
    with open(filepath, "rb") as f:
        expected_hash = hashlib.sha256(f.read()).hexdigest()
    calculated_hash = get_file_hash(filepath)
    # assert the output matches system truth
    assert calculated_hash == expected_hash
    os.remove(filepath)
# verify composite risk calculation bounds
def test_risk_score_bounds():
    from main import calculate_composite_risk
    score = calculate_composite_risk()
    # assert the math never exceeds limits
    assert score >= 0
    assert score <= 100
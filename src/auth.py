import protocol
import config

def is_letter(char: str) -> bool:
    return ("a" <= char <= "z") or ("A" <= char <= "Z")
def is_number(char: str) -> bool:
    return ("0" <= char <= "9")
def is_underscore(char: str) -> bool:
    return char == "_"
def validate_username(username: str) -> bool:
    if username == "" or username is None:
        return False
    if len(username) > config.MAX_USERNAME:
        return False
    for char in username:
        if not is_letter(char) and not is_number(char) and not is_underscore(char):
            return False
    return True


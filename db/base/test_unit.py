from main import Utils,create_access_token,create_refresh_token
from jose import jwt
from config import settings


def test_access_token():
    user_id=1
    role='user'
    token=create_access_token(user_id,role)

    assert isinstance(token,str)

    payload=jwt.decode(token,settings.SECRET_KEY,algorithms=[settings.ALGORITHM])
    assert payload['sub']==str(user_id)
    assert payload['role']==role
    assert payload['type']=='access'
def test_hashed_password_and_verify():
    password='StrongPassword123'
    hashed=Utils.password_hash(password)

    assert Utils.verify_password(password,hashed) is True
    assert Utils.verify_password('WrongPassword',hashed) is False
def test_refresh_token():
    user_id=2
    role='user'
    token=create_refresh_token(user_id,role)

    assert isinstance(token,str)

    payload=jwt.decode(token,settings.SECRET_KEY,algorithms=[settings.ALGORITHM])
    assert payload['sub']==str(user_id)
    assert payload['role']==role
    assert payload['type']=='refresh'
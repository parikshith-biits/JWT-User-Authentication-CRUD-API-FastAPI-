from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel
from typing import Annotated
from sqlalchemy.orm import Session
from sqlalchemy import Column, Integer, String
import jwt 
from fastapi.security import HTTPBearer
from fastapi.security import HTTPAuthorizationCredentials
from pwdlib import PasswordHash
from database import Base, engine, SessionLocal
from datetime import datetime, timedelta, timezone
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jwt.exceptions import InvalidTokenError

SECRET_KEY = "Twz_VvDZJW70fq2fb7xq8Dnh51j5tB4oiiYiwN3gYM8"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1

class Token(BaseModel):
    access_token: str
    token_type: str     

class UserCreate(BaseModel):
    name:str
    email:str
    full_name:str| None = None
    password:str

password_hash = PasswordHash.recommended()
DUMMY_HASH = password_hash.hash("dummypassword")
# oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login/")
oauth2_scheme = HTTPBearer()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100))
    email = Column(String(100), unique=True, index=True)
    full_name = Column(String(150), nullable=True)
    hashed_password = Column(String(255))

app = FastAPI()

def get_db():
    db =SessionLocal()
    try:
        yield db
    finally:
        db.close()

def verify_password(plain_password,hashed_password):
    return password_hash.verify(plain_password,hashed_password)

def get_password_hash(password):
    return password_hash.hash(password)

def create_access_token(data:dict, expires_delta:timedelta| None = None):
    to_encode =data.copy()
    if expires_delta:
        expire=datetime.now(timezone.utc)+expires_delta
    else:
        expire=datetime.now(timezone.utc)+timedelta(minutes=15)
    to_encode.update({"exp":expire})
    encoded_jwt = jwt.encode(to_encode,SECRET_KEY,algorithm=ALGORITHM)
    return encoded_jwt

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    token = credentials.credentials
    credentials_exception = HTTPException(
        status_code=401,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")

        if user_id is None:
            raise credentials_exception

    except InvalidTokenError:
        raise credentials_exception

    user = db.query(User).filter(User.id == int(user_id)).first()
    if user is None:
        raise credentials_exception

    return user



Base.metadata.create_all(bind=engine)

class UserUpdate(BaseModel):
    name:str| None = None
    email:str| None = None
    full_name:str| None = None

class UserResponse(BaseModel):
    id:int | None = None
    name:str | None = None
    email:str | None = None
    full_name:str| None = None

    class Config:
        from_attributes = True

@app.post("/login/", response_model=Token)
def login(form_data:OAuth2PasswordRequestForm=Depends(),db:Session=Depends(get_db)):
    user =db.query(User).filter(User.email==form_data.username).first()
    if not user:
        verify_password(form_data.password,DUMMY_HASH)
        raise HTTPException(status_code=401,detail="Incorrect email or password")
    
    if not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401,detail="Incorrect email or password")
    
    access_token = create_access_token(
    data={"sub": str(user.id)},
    expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
)
    return {"access_token":access_token,"token_type":"Bearer"}

@app.get("/auth/me")
def auth_me(current_user:User=Depends(get_current_user)):
    return {"message": f"Welcome{current_user.name}"}

@app.post("/users/", response_model=UserResponse)
def create_user(user:UserCreate, db:Session = Depends(get_db)):
    db_user = User(
        name = user.name,
        email = user.email,
        full_name = user.full_name,
        hashed_password = get_password_hash(user.password)
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

@app.get("/users/me")
def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

@app.get("/users/{user_id}", response_model=UserResponse)
def get_user(user_id:int, db:Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    return user

@app.patch("/users/{user_id}", response_model=UserResponse)
def patch_user(user_id:int, user_update: UserUpdate, db:Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    if user_update.name is not None:
        user.name = user_update.name

    if user_update.email is not None:
        user.email = user_update.email

    if user_update.full_name is not None:
        user.full_name = user_update.full_name

    db.commit()
    db.refresh(user)
    return user

@app.put("/users/{user_id}", response_model=UserResponse)
def put_user(user_id:int,user_data:UserCreate,db:Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    user.name = user_data.name
    user.email = user_data.email
    user.full_name = user_data.full_name

    db.commit()
    db.refresh(user)
    return user

@app.delete("/users/{user_id}")
def delete_user(user_id:int,db:Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    db.delete(user)
    db.commit()

    return {"message":"User deleted successfully"}


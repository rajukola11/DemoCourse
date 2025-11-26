# backend/app/main.py  (updated)
import os
import uuid
from datetime import datetime, timedelta
from typing import Optional, List

from fastapi import FastAPI, HTTPException, Depends, status, Header, UploadFile, File, Form
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from passlib.context import CryptContext
import jwt

# ---------- Configuration ----------
DB_URL = os.getenv("DATABASE_URL", "postgresql://postgres:postgres@db:5432/postgres")
if DB_URL.startswith("postgres://"):
    DB_URL = DB_URL.replace("postgres://", "postgresql://", 1)

SECRET_KEY = os.getenv("SECRET_KEY", "supersecret")  # change for production
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

# ---------- Upload config ----------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)  # ensure folder exists

# ---------- Database (SQLAlchemy) ----------
engine = create_engine(DB_URL, echo=False)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()

# ---------- Password hashing ----------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ---------- Models ----------
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_admin = Column(Boolean, default=False)

class Video(Base):
    __tablename__ = "videos"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    filename = Column(String, nullable=False)  # stored filename on disk
    url = Column(String, nullable=False)       # public URL path (e.g. /uploads/xxx.mp4)
    uploaded_at = Column(DateTime, default=datetime.utcnow)
    uploaded_by = Column(Integer, nullable=True)  # user id who uploaded

# Create tables (simple approach for demo)
Base.metadata.create_all(bind=engine)

# ---------- Pydantic Schemas ----------
class SignupIn(BaseModel):
    name: Optional[str]
    email: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

class UserOut(BaseModel):
    id: int
    name: Optional[str] = None
    email: str
    is_admin: bool

class VideoOut(BaseModel):
    id: int
    title: str
    url: str
    uploaded_at: datetime
    uploaded_by: Optional[int]

# ---------- Utility functions ----------
def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token

def decode_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

# ---------- FastAPI app and CORS ----------
app = FastAPI(title="Minimal Auth API with Video Uploads")

# main.py (edit this part)
origins = [
    "https://demo-course-frontend.vercel.app",  # <-- add your Vercel URL
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    # add other domains if needed
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,    # ok to set ["*"] for quick testing (not recommended for prod)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static route for serving uploaded files:
# Note: in Docker, ensure /app/backend/app/uploads persists or is accessible.
app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")

# ---------- DB dependency ----------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ---------- Routes ----------
@app.get("/health")
def health():
    return {"ok": True}

@app.post("/auth/signup", response_model=UserOut)
def signup(data: SignupIn, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == data.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    hashed = get_password_hash(data.password)
    new_user = User(name=data.name, email=data.email, hashed_password=hashed, is_admin=False)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return UserOut(id=new_user.id, name=new_user.name, email=new_user.email, is_admin=new_user.is_admin)

@app.post("/auth/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token_data = {"sub": str(user.id), "email": user.email, "is_admin": user.is_admin}
    access_token = create_access_token(token_data)
    return Token(access_token=access_token)

# Helper to get current user from Authorization header
def get_current_user(authorization: str = Header(...), db: Session = Depends(get_db)) -> User:
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")
    token = authorization.split(" ", 1)[1]
    payload = decode_token(token)
    user_id = int(payload.get("sub"))
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

@app.get("/users/me", response_model=UserOut)
def read_me(current_user: User = Depends(get_current_user)):
    return UserOut(id=current_user.id, name=current_user.name, email=current_user.email, is_admin=current_user.is_admin)

@app.get("/admin/health")
def admin_health(current_user: User = Depends(get_current_user)):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return {"status": "ok", "admin": current_user.email}

# ---------- Video endpoints ----------
@app.post("/admin/videos", response_model=VideoOut)
def upload_video(
    title: str = Form(...),
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # ensure admin
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin privileges required")

    # basic allowed extensions check (extend as needed)
    allowed_ext = {".mp4", ".webm", ".ogg", ".mov"}
    _, ext = os.path.splitext(file.filename or "")
    if ext.lower() not in allowed_ext:
        raise HTTPException(status_code=400, detail=f"Unsupported file type: {ext}")

    # create unique filename
    unique_name = f"{uuid.uuid4().hex}{ext}"
    dest_path = os.path.join(UPLOAD_DIR, unique_name)

    # save file
    with open(dest_path, "wb") as out_file:
        contents = file.file.read()
        out_file.write(contents)

    public_url = f"/uploads/{unique_name}"

    new_video = Video(title=title, filename=unique_name, url=public_url, uploaded_by=current_user.id)
    db.add(new_video)
    db.commit()
    db.refresh(new_video)

    return VideoOut(
        id=new_video.id,
        title=new_video.title,
        url=new_video.url,
        uploaded_at=new_video.uploaded_at,
        uploaded_by=new_video.uploaded_by
    )

@app.get("/videos", response_model=List[VideoOut])
def list_videos(db: Session = Depends(get_db)):
    videos = db.query(Video).order_by(Video.uploaded_at.desc()).all()
    return [
        VideoOut(
            id=v.id,
            title=v.title,
            url=v.url,
            uploaded_at=v.uploaded_at,
            uploaded_by=v.uploaded_by
        )
        for v in videos
    ]

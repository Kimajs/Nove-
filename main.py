from fastapi import FastAPI, Request, Depends, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import create_engine, Column, Integer, String, Float
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from passlib.hash import bcrypt
import secrets, hmac, hashlib

DB_URL = "sqlite:///./bank.db"  # v Lovable změň na Postgres

engine = create_engine(DB_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_pw = Column(String)
    balance = Column(Integer, default=100000)  # 1000.00 v centech
    server_seed = Column(String, default=secrets.token_hex(32))
    server_seed_hash = Column(String, default="")
    nonce = Column(Integer, default=0)

Base.metadata.create_all(bind=engine)

app = FastAPI()
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

HOUSE_EDGE = 0.015

def roll(server_seed: str, client_seed: str, nonce: int) -> int:
    msg = f"{client_seed}:{nonce}".encode()
    digest = hmac.new(server_seed.encode(), msg, hashlib.sha256).digest()
    return int.from_bytes(digest[:4], "big") % 100

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

@app.post("/register")
def register(email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(400, "Email exists")
    hashed = bcrypt.hash(password)
    u = User(email=email, hashed_pw=hashed)
    u.server_seed = secrets.token_hex(32)
    u.server_seed_hash = hashlib.sha256(u.server_seed.encode()).hexdigest()
    db.add(u)
    db.commit()
    return RedirectResponse("/", status_code=302)

@app.post("/login")
def login(email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    u = db.query(User).filter(User.email == email).first()
    if not u or not bcrypt.verify(password, u.hashed_pw):
        raise HTTPException(400, "Bad login")
    response = RedirectResponse("/game", status_code=302)
    response.set_cookie("uid", str(u.id))
    return response

def current_user(request: Request, db: Session):
    uid = request.cookies.get("uid")
    if not uid:
        raise HTTPException(403, "Not logged in")
    u = db.query(User).filter(User.id == int(uid)).first()
    if not u: raise HTTPException(403)
    return u

@app.get("/game", response_class=HTMLResponse)
def game(request: Request, db: Session = Depends(get_db)):
    u = current_user(request, db)
    return templates.TemplateResponse("game.html", {
        "request": request,
        "balance": u.balance/100,
        "server_seed_hash": u.server_seed_hash,
        "nonce": u.nonce
    })

@app.post("/bet")
def bet(request: Request, amount: int = Form(...), guess: str = Form(...),
        target: int = Form(...), client_seed: str = Form("client"),
        db: Session = Depends(get_db)):
    u = current_user(request, db)
    if amount <= 0 or u.balance < amount:
        raise HTTPException(400, "Invalid balance/amount")
    if guess not in ("high","low") or not (1 <= target <= 99):
        raise HTTPException(400, "Bad params")

    r = roll(u.server_seed, client_seed, u.nonce)
    u.nonce += 1

    if guess == "high":
        p = (99 - target) / 100.0
        win = r > target
    else:
        p = target / 100.0
        win = r < target

    if p <= 0: raise HTTPException(400, "Impossible target")
    payout_mult = (1 - HOUSE_EDGE) * (1 / p)
    delta = int(round(amount * (payout_mult - 1))) if win else -amount
    u.balance += delta
    db.commit()

    return {"roll": r, "win": win, "mult": round(payout_mult,4), "balance": u.balance/100}


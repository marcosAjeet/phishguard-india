# Installation & Free Deployment Checklist

**Owner:** Student 5 — Rajnish Kumar Gupta (`12317407`)

## 1. Local Prerequisites (All Free)
- **Python 3.10+** (`python.org`)
- **Node.js 18+** (`nodejs.org`)
- **Git** (`git-scm.com`)
- **VS Code** (`code.visualstudio.com`)

## 2. Local Setup & Run
```powershell
# 1. Install backend dependencies
pip install -r backend/requirements.txt

# 2. Install frontend dependencies
cd frontend
npm install

# 3. Run backend (Terminal 1 from project root)
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload

# 4. Run frontend (Terminal 2)
cd frontend
npm run dev
```

## 3. Free Cloud Deployment (Render + Vercel)
- **Backend on Render (Free Web Service):**
  - Build command: `pip install -r backend/requirements.txt`
  - Start command: `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`
- **Frontend on Vercel / Render Static Site:**
  - Root directory: `frontend`
  - Build command: `npm run build`
  - Output directory: `dist`

from fastapi import FastAPI

from ultimateprotector_agent.asgi import UltimateProtectorMiddleware

app = FastAPI()

app.add_middleware(
    UltimateProtectorMiddleware,
    license_key="UP_LIVE_...",
    api_url="http://localhost:8000/api",
)


@app.get("/")
def root():
    return {"ok": True}

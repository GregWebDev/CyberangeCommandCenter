from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
from routes import router
from auth_routes import router as auth_router

# Create FastAPI instance
app = FastAPI(
    title="Cyberange Command Center API",
    description="A FastAPI application for emitting alerts",
    version="1.0.0"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allows all origins
    allow_credentials=True,
    allow_methods=["*"],  # Allows all methods
    allow_headers=["*"],  # Allows all headers
)

# Include the routers
app.include_router(router)
app.include_router(auth_router)

@app.get("/")
async def root():
    """Health check endpoint"""
    return {"message": "Cyberange Command Center API is running"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)

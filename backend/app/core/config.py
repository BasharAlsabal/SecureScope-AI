from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "SecureScope AI"
    API_PREFIX: str = "/api/v1"
    FRONTEND_ORIGIN: str = "http://localhost:3000"
    REQUEST_TIMEOUT_SECONDS: int = 10

    class Config:
        env_file = ".env"


settings = Settings()
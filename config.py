from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # ===== Database =====
    DATABASE_URL: str

    # ===== Security =====
    SECRET_KEY: str
    ALGORITHM: str = "HS256"

    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30

    # ===== Redis =====
    REDIS_URL: str

    # ===== Pydantic v2 config =====
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",   # лишние переменные в .env не ломают приложение
    )


settings = Settings()

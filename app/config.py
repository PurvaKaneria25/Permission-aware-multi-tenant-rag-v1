from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    ENVIRONMENT: str = "development"
    PROJECT_NAME: str = "Permission-Aware Multi-Tenant RAG"
    DEBUG: bool = False

    DATABASE_URL: str = "postgresql+asyncpg://app_role:app_secure_password@localhost:5432/rag_db"
    MIGRATION_DATABASE_URL: str = (
        "postgresql+asyncpg://postgres:postgres_admin_password@localhost:5432/rag_db"
    )

    JWT_SECRET_KEY: str = "dev_secret_key_change_in_production_min_32_bytes_super_secure!"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Embedding configuration
    # Must match the dimension of the model in use.
    # 1536 = OpenAI text-embedding-3-small / ada-002
    # 384  = sentence-transformers/all-MiniLM-L6-v2
    EMBEDDING_DIM: int = 1536
    EMBEDDING_PROVIDER: str = "mock"  # "mock" | "openai"
    OPENAI_API_KEY: str = ""

    # LLM configuration
    LLM_PROVIDER: str = "mock"  # "mock" | "openai"
    LLM_MODEL: str = "mock-llm-v1"

    # Ingestion configuration
    CHUNK_SIZE: int = 512  # characters per chunk
    CHUNK_OVERLAP: int = 64  # overlap characters between chunks

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()

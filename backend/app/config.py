import os
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]
# Where .env and the database live. The desktop app points this at a per-user folder.
HOME = Path(os.environ.get("CUSTOS_HOME") or ROOT)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=HOME / ".env", env_prefix="CUSTOS_", extra="ignore")

    llm_provider: str = "auto"
    ollama_base_url: str = "http://127.0.0.1:11434/v1"
    ollama_model: str = ""
    ollama_num_ctx: int = 8192
    ollama_keep_alive: str = "30m"
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"
    openai_api_key: str = ""
    llm_timeout: float = 120.0
    database_url: str = f"sqlite:///{HOME / 'data' / 'custos.db'}"
    step_delay: float = 0.7
    seed_on_start: bool = False
    web_dir: str = str(ROOT / "frontend" / "out")  # static interface, served when present
    allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    @property
    def provider(self) -> str:
        choice = self.llm_provider.lower().strip()
        if choice in {"mock", "ollama", "openai"}:
            return choice
        if self.openai_api_key:
            return "openai"
        if self.ollama_model:
            return "ollama"
        return "mock"

    @property
    def model_name(self) -> str:
        if self.provider == "openai":
            return self.openai_model
        if self.provider == "ollama":
            return self.ollama_model or "llama3.2"
        return "deterministic-mock"

    @property
    def origins(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

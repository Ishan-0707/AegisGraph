"""Local CPU SentenceTransformers embedder (`all-MiniLM-L6-v2`) with caching."""

from functools import lru_cache
from threading import Lock

from sentence_transformers import SentenceTransformer

from app.core.config import get_settings

_MODEL_LOCK = Lock()


@lru_cache(maxsize=2)
def _load_sentence_transformer(model_name: str) -> SentenceTransformer:
    """Load SentenceTransformer strictly on CPU without re-initializing on every call."""
    return SentenceTransformer(model_name, device="cpu")


def get_embedder(model_name: str | None = None) -> SentenceTransformer:
    name = model_name or get_settings().rag_embedding_model
    with _MODEL_LOCK:
        return _load_sentence_transformer(name)


def embed_texts(texts: list[str], *, model_name: str | None = None) -> list[list[float]]:
    """Compute L2-normalized 384-d cosine embeddings for a list of text chunks."""
    if not texts:
        return []
    model = get_embedder(model_name)
    vectors = model.encode(
        texts,
        normalize_embeddings=True,
        show_progress_bar=False,
        convert_to_numpy=True,
    )
    return [row.astype(float).tolist() for row in vectors]


def embed_query(query: str, *, model_name: str | None = None) -> list[float]:
    """Compute a single L2-normalized embedding vector for query retrieval."""
    res = embed_texts([query], model_name=model_name)
    return res[0]

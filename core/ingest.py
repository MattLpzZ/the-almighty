import os
from pathlib import Path
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_community.vectorstores import Chroma

DOCS_DIR = os.getenv("VAULT_DIR", "./Obsidian_Brain")
DB_DIR = "./chroma_db"

def load_markdown_files(directory: str) -> list[Document]:
    docs = []
    vault = Path(directory)
    md_files = list(vault.rglob("*.md")) + list(vault.rglob("*.txt"))
    print(f"Archivos encontrados: {len(md_files)}")
    for path in md_files:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if text.strip():
                docs.append(Document(
                    page_content=text,
                    metadata={"source": str(path)}
                ))
        except Exception as e:
            print(f"  Saltando {path.name}: {e}")
    return docs

def main():
    print("Iniciando proceso de ingesta...")

    if not os.path.exists(DOCS_DIR):
        print(f"No se encontró la carpeta: {DOCS_DIR}")
        return

    print(f"Cargando documentos desde: {DOCS_DIR}")
    docs = load_markdown_files(DOCS_DIR)

    if not docs:
        print("No se encontraron archivos .md o .txt con contenido.")
        return

    print(f"Documentos cargados: {len(docs)}")

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=1000,
        chunk_overlap=200,
        length_function=len,
    )
    chunks = splitter.split_documents(docs)
    print(f"Fragmentos generados: {len(chunks)}")

    print("Cargando modelo de embeddings...")
    embeddings = HuggingFaceEmbeddings(model_name="all-MiniLM-L6-v2")

    print("Guardando en ChromaDB...")
    Chroma.from_documents(chunks, embeddings, persist_directory=DB_DIR)

    print(f"Ingesta completada. {len(chunks)} fragmentos indexados.")
    print("Ahora puedes ejecutar: python chat.py")

if __name__ == "__main__":
    main()

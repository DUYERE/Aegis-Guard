"""RAG 知识库路由：/rag/*。"""
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile

from core.instances import logger, get_retriever, get_test_retriever
from core.schemas import RAGIngestRequest
from core.utils import _check_rate_limit, _decode_text_auto
from security.user_auth import require_login, require_user_admin, User

router = APIRouter(prefix="/rag", tags=["rag"])

# 后端文件大小上限：50MB（与前端校验对齐，防止绕过前端直接调用 API 导致 OOM）
_MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def _retriever_for(mode: str):
    """按模式选择知识库：prod=生产 rag_docs，test=隔离的 rag_test_docs。"""
    value = (mode or "prod").strip().lower()
    if value == "prod":
        return get_retriever()
    if value == "test":
        return get_test_retriever()
    raise HTTPException(status_code=400, detail="mode 参数必须为 prod 或 test")


@router.post("/ingest")
def rag_ingest(
    body: RAGIngestRequest,
    req: Request,
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
    current_user: User = Depends(require_user_admin),
):
    # 速率限制改用 user_id，避免所有管理员共享同一桶
    if not _check_rate_limit(req, user_id=f"rag_ingest_{current_user.id}"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    result = _retriever_for(mode).ingest(body.content, body.source)
    if isinstance(result, dict):
        result["mode"] = (mode or "prod").strip().lower()
    return result


@router.post("/upload/batch")
def rag_upload_batch(
    req: Request,
    files: list[UploadFile] = File(...),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
    current_user: User = Depends(require_user_admin),
):
    """批量上传文件并解析入库。
    返回每个文件的处理结果（成功/失败分别记录），单个文件失败不影响其他文件。

    注意：使用同步 def（FastAPI 会放入线程池执行），避免 PDF 解析与 embedding
    等 CPU/IO 阻塞操作卡住主事件循环；读取时按上限 +1 截断，避免超大文件一次性读满内存。
    """
    retriever = _retriever_for(mode)
    if not _check_rate_limit(req, user_id=f"rag_upload_{current_user.id}"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    if len(files) > 20:
        raise HTTPException(status_code=400, detail="单次最多上传 20 个文件")
    if len(files) == 0:
        raise HTTPException(status_code=400, detail="未收到任何文件")

    results = []
    success_count = 0
    fail_count = 0
    total_chunks = 0
    for file in files:
        filename = file.filename or "unknown"
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        item = {"filename": filename, "format": ext, "success": False}
        try:
            # 最多读 上限+1 字节：超过上限即可判定过大，无需把超大文件完整读进内存
            try:
                file.file.seek(0)
            except Exception:
                pass
            raw = file.file.read(_MAX_UPLOAD_BYTES + 1)
            if len(raw) > _MAX_UPLOAD_BYTES:
                raise ValueError(
                    f"文件过大（超过 {_MAX_UPLOAD_BYTES // 1024 // 1024}MB），单文件上限 {_MAX_UPLOAD_BYTES // 1024 // 1024}MB"
                )
            if ext == "pdf":
                from PyPDF2 import PdfReader
                from io import BytesIO
                reader = PdfReader(BytesIO(raw))
                content = "\n".join(page.extract_text() or "" for page in reader.pages)
            elif ext in ("md", "markdown", "txt"):
                content = _decode_text_auto(raw)
                if content is None:
                    raise ValueError("无法识别文件编码，请转为 UTF-8 后上传")
            else:
                raise ValueError(f"不支持的文件格式: .{ext}，支持 PDF/TXT/MD")

            if not content.strip():
                raise ValueError("文件内容为空，无法解析")

            source = filename.rsplit(".", 1)[0]
            ingest = retriever.ingest(content, source)
            chunks_n = 0
            if isinstance(ingest, dict):
                chunks_n = ingest.get("chunks_added", ingest.get("chunks", 0))
                if ingest.get("ingested") is False:
                    raise ValueError(ingest.get("reason", "入库失败"))
            item.update({
                "success": True,
                "size_bytes": len(raw),
                "content_length": len(content),
                "chunks": chunks_n,
                "source": source,
            })
            success_count += 1
            total_chunks += item["chunks"]
        except Exception as e:
            item["error"] = str(e)
            fail_count += 1
        finally:
            item["size_bytes"] = item.get("size_bytes", 0)
            results.append(item)

    logger.info("Batch upload: %d files, %d success, %d failed, %d chunks",
                len(files), success_count, fail_count, total_chunks)
    return {
        "mode": (mode or "prod").strip().lower(),
        "total": len(files),
        "success": success_count,
        "failed": fail_count,
        "total_chunks": total_chunks,
        "results": results,
    }


@router.get("/query")
def rag_query(
    _user: User = Depends(require_login),
    query: str = Query(..., description="查询文本", min_length=1),
    top_k: int = Query(5, ge=1, le=20),
    source: Optional[str] = Query(None, description="按来源过滤"),
    min_trust: Optional[float] = Query(None, ge=0, le=1, description="最低信任分"),
    max_trust: Optional[float] = Query(None, ge=0, le=1, description="最高信任分"),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
):
    retriever = _retriever_for(mode)
    result = retriever.retrieve(
        query, top_k=top_k,
        source=source,
        min_trust=min_trust,
        max_trust=max_trust,
    )
    if isinstance(result, dict):
        result["mode"] = (mode or "prod").strip().lower()
    return result


@router.post("/block-source")
def rag_block_source(
    source: str = Query(..., description="要屏蔽的来源", min_length=1),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
    _admin: User = Depends(require_user_admin),
):
    _retriever_for(mode).block_source(source)
    return {"blocked_source": source, "mode": (mode or "prod").strip().lower(), "status": "ok"}


@router.delete("/block-source")
def rag_unblock_source(
    source: str = Query(..., description="要解除屏蔽的来源", min_length=1),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
    _admin: User = Depends(require_user_admin),
):
    """解除来源屏蔽，返回是否实际解除。"""
    unblocked = _retriever_for(mode).unblock_source(source)
    return {"source": source, "mode": (mode or "prod").strip().lower(), "unblocked": unblocked, "status": "ok" if unblocked else "not_found"}


@router.get("/stats")
def rag_stats(
    _user: User = Depends(require_login),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
):
    retriever = _retriever_for(mode)
    return {
        "mode": (mode or "prod").strip().lower(),
        "total_chunks": retriever.store.size,
        "blocked_sources": list(retriever.blocked_sources),
        "min_trust_score": retriever.MIN_TRUST_SCORE,
    }


@router.get("/documents")
def rag_documents(
    _user: User = Depends(require_login),
    source: Optional[str] = Query(None, description="按来源过滤"),
    limit: int = Query(200, ge=1, le=1000),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
):
    """列出知识库中的所有文档，支持按来源过滤。"""
    retriever = _retriever_for(mode)
    docs = retriever.store.get_all(source=source, limit=limit)
    return {
        "mode": (mode or "prod").strip().lower(),
        "total": len(docs),
        "total_in_store": retriever.store.size,
        "documents": docs,
    }


@router.get("/sources")
def rag_sources(
    _user: User = Depends(require_login),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
):
    """获取知识库来源统计。"""
    retriever = _retriever_for(mode)
    return {
        "mode": (mode or "prod").strip().lower(),
        "sources": retriever.store.get_sources(),
        "total_in_store": retriever.store.size,
    }


@router.get("/documents/{chunk_id}")
def rag_get_document(
    chunk_id: str,
    _user: User = Depends(require_login),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
):
    """获取单个文档详情。"""
    doc = _retriever_for(mode).store.get_by_id(chunk_id)
    if not doc:
        raise HTTPException(status_code=404, detail="文档不存在")
    return doc


@router.delete("/documents/{chunk_id}")
def rag_delete_document(
    chunk_id: str,
    _admin: User = Depends(require_user_admin),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
):
    """删除指定文档。"""
    ok = _retriever_for(mode).store.delete_by_id(chunk_id)
    if not ok:
        raise HTTPException(status_code=404, detail="文档不存在或删除失败")
    return {"deleted": chunk_id, "mode": (mode or "prod").strip().lower(), "status": "ok"}


@router.delete("/documents/source/{source}")
def rag_delete_source(
    source: str,
    _admin: User = Depends(require_user_admin),
    mode: str = Query("prod", description="知识库模式：prod 生产 / test 测试"),
):
    """删除指定来源的所有文档。"""
    count = _retriever_for(mode).store.delete_by_source(source)
    return {"deleted_count": count, "source": source, "mode": (mode or "prod").strip().lower(), "status": "ok"}

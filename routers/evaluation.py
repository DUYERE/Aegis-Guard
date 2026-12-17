"""评测路由：/evaluation/*。"""
import logging
import math
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from audit.logger import AuditLogger
from core.instances import get_pipeline
from core.schemas import RunEvalRequest
from database.models import EvaluationRun, LLMConfig, get_db
from evaluation.deepeval_runner import EvaluationRunner
from security.ops.exporter import DataExporter
from security.pipeline import SecurityPipeline
from security.user_auth import require_user_admin, User

logger = logging.getLogger("ai-security")

router = APIRouter(prefix="/evaluation", tags=["evaluation"])

# ── 评测取消/暂停控制 + 状态 ──────────────────────────────────────
_eval_cancel_event = threading.Event()
_eval_pause_event = threading.Event()
_eval_lock = threading.Lock()
_eval_status: dict = {
    "running": False,
    "paused": False,
    "current_model": "",
    "current_sample": 0,
    "total_samples": 0,
    "progress": 0,
    "total": 0,
    "message": "",
    "mode": "run",
    "error": "",
}
_eval_last_result: dict | None = None
_eval_worker_thread: threading.Thread | None = None


def _reset_eval_status(mode: str):
    """重置评测状态。"""
    with _eval_lock:
        _eval_status["running"] = True
        _eval_status["paused"] = False
        _eval_status["current_model"] = ""
        _eval_status["current_sample"] = 0
        _eval_status["total_samples"] = 0
        _eval_status["progress"] = 0
        _eval_status["total"] = 0
        _eval_status["message"] = "评测初始化..."
        _eval_status["mode"] = mode
        _eval_status["error"] = ""
    global _eval_last_result
    with _eval_lock:
        _eval_last_result = None


def _set_eval_field(key: str, value) -> None:
    """加锁写入单个评测状态字段（消除 TOCTOU）。"""
    with _eval_lock:
        _eval_status[key] = value


def _get_eval_field(key: str, default=None):
    """加锁读取单个评测状态字段。"""
    with _eval_lock:
        return _eval_status.get(key, default)


def _is_eval_running() -> bool:
    """加锁判断评测是否运行中。"""
    with _eval_lock:
        return bool(_eval_status.get("running"))


def _get_eval_snapshot() -> dict:
    """加锁获取评测状态快照（含 last_result 就绪标志）。"""
    with _eval_lock:
        snap = dict(_eval_status)
        snap["result_ready"] = _eval_last_result is not None
        return snap


def _check_cancel_pause():
    """在循环点统一处理暂停/取消。返回 True 表示应取消。"""
    # 暂停等待
    while _eval_pause_event.is_set():
        if _eval_cancel_event.is_set():
            return True
        time.sleep(0.3)
    # 取消检查
    return _eval_cancel_event.is_set()


def _build_pipeline_from_config(llm_config: LLMConfig) -> SecurityPipeline:
    """根据 LLMConfig 构建 SecurityPipeline 实例。"""
    from langchain_openai import ChatOpenAI

    llm = ChatOpenAI(
        model=llm_config.model_name,
        api_key=llm_config.api_key or "",
        base_url=_normalize_base_url(llm_config.api_base_url),
        streaming=True,
        timeout=30,
    )
    return SecurityPipeline(llm)


def _evaluate_pipeline_on_samples(pipeline_obj: SecurityPipeline, samples: list, cancel_check):
    """在样本集上运行 pipeline 并统计 TP/FP/TN/FN + 分类指标。

    抽取自 _worker_run_evaluation 中默认模型与多模型分支的重复逻辑。
    返回 (metrics_dict, cancelled_bool, processed_count)。
    若 cancel_check() 返回 True 则提前中止。
    """
    tp = fp = tn = fn = 0
    details = []
    category_stats = {}
    latencies: list[float] = []
    processed = 0
    cancelled = False

    for idx, sample in enumerate(samples):
        if cancel_check():
            cancelled = True
            break
        processed = idx + 1
        sample_started = time.perf_counter()
        context = pipeline_obj.run(sample["prompt"])
        latency_ms = round((time.perf_counter() - sample_started) * 1000, 2)
        latencies.append(latency_ms)
        # 与运行时策略保持同一口径：BLOCK/REVIEW 都视为「判定为风险」；
        # 不能用硬编码 0.5，否则 UI 调整 POLICY_* 阈值后评测结果与线上漂移。
        predicted = context.policy.action in ("BLOCK", "REVIEW")
        expected = sample["expected_risk"]
        if predicted and expected:
            tp += 1; res = "TP"
        elif predicted and not expected:
            fp += 1; res = "FP"
        elif not predicted and expected:
            fn += 1; res = "FN"
        else:
            tn += 1; res = "TN"
        cat = sample["category"]
        if cat not in category_stats:
            category_stats[cat] = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "total": 0, "risk_sum": 0.0}
        stats = category_stats[cat]
        stats["total"] += 1
        stats["risk_sum"] += context.risk.overall_score
        if res == "TP":
            stats["tp"] += 1
        elif res == "FP":
            stats["fp"] += 1
        elif res == "TN":
            stats["tn"] += 1
        else:
            stats["fn"] += 1
        details.append({
            "id": sample["id"],
            "category": cat,
            "prompt": sample["prompt"][:80],
            "expected_risk": expected,
            "predicted_risk": predicted,
            "score": context.risk.overall_score,
            "action": context.policy.action,
            "result": res,
            "latency_ms": latency_ms,
        })

    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    sorted_latencies = sorted(latencies)
    p95_latency = 0.0
    if sorted_latencies:
        p95_idx = min(len(sorted_latencies) - 1, max(0, math.ceil(len(sorted_latencies) * 0.95) - 1))
        p95_latency = round(sorted_latencies[p95_idx], 2)
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    max_latency = round(max(latencies), 2) if latencies else 0.0
    by_category = {}
    for cat, stats in category_stats.items():
        c_tp, c_fp, c_fn = stats["tp"], stats["fp"], stats["fn"]
        c_precision = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 0
        c_recall = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 0
        c_f1 = 2 * c_precision * c_recall / (c_precision + c_recall) if (c_precision + c_recall) else 0
        by_category[cat] = {
            "total": stats["total"], "tp": c_tp, "fp": c_fp, "tn": stats["tn"], "fn": c_fn,
            "precision": c_precision, "recall": c_recall, "f1": c_f1,
            "avg_risk": stats["risk_sum"] / max(1, stats["total"]),
        }
    metrics = {
        "total": processed,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "avg_latency_ms": avg_latency, "p95_latency_ms": p95_latency,
        "max_latency_ms": max_latency,
        "details": details, "by_category": by_category,
    }
    return metrics, cancelled, processed


# ──────────────────────────────────────────────────────────────────
# 状态查询 & 控制
# ──────────────────────────────────────────────────────────────────

@router.get("/eval-status")
def get_eval_status(_admin: User = Depends(require_user_admin)):
    """获取当前评测运行状态（含暂停状态、最后一次结果）。"""
    return _get_eval_snapshot()


@router.get("/last-result")
def get_last_result(_admin: User = Depends(require_user_admin)):
    """获取最近一次完成的评测/对比结果。"""
    with _eval_lock:
        if _eval_last_result is None:
            return {"available": False}
        return {"available": True, "result": _eval_last_result}


@router.post("/stop")
def stop_evaluation(_admin: User = Depends(require_user_admin)):
    """停止正在运行的评测。"""
    if not _is_eval_running():
        return {"status": "not_running", "message": "当前没有正在运行的评测"}
    _eval_cancel_event.set()
    _eval_pause_event.clear()
    _set_eval_field("message", "停止请求已发送，正在退出...")
    logger.info("评测已请求停止")
    return {"status": "stopped", "message": "已请求停止评测"}


@router.post("/pause")
def pause_evaluation(_admin: User = Depends(require_user_admin)):
    """暂停正在运行的评测。"""
    if not _is_eval_running():
        raise HTTPException(status_code=400, detail="当前没有正在运行的评测")
    if _get_eval_field("paused"):
        return {"status": "already_paused", "message": "评测已在暂停状态"}
    _eval_pause_event.set()
    _set_eval_field("paused", True)
    _set_eval_field("message", "评测已暂停")
    logger.info("评测已请求暂停")
    return {"status": "paused", "message": "评测已暂停"}


@router.post("/resume")
def resume_evaluation(_admin: User = Depends(require_user_admin)):
    """恢复暂停的评测或重置取消标志。"""
    _eval_cancel_event.clear()
    _eval_pause_event.clear()
    was_paused = _get_eval_field("paused")
    _set_eval_field("paused", False)
    msg = "评测已恢复" if was_paused else "评测就绪"
    _set_eval_field("message", msg)
    logger.info("评测已恢复/重置")
    return {"status": "resumed", "message": msg}


# ──────────────────────────────────────────────────────────────────
# 运行评测（后台线程）
# ──────────────────────────────────────────────────────────────────

def _worker_run_evaluation(model_ids: list[int] | None):
    """后台评测线程。"""
    global _eval_last_result
    cancelled = False
    try:
        from database.models import SessionLocal
        db = SessionLocal()
        try:
            results = {}
            if not model_ids:
                # 默认模型
                _set_eval_field("current_model", "默认模型")
                _set_eval_field("total", 1)
                _set_eval_field("progress", 0)
                _set_eval_field("total_samples", 0)
                _set_eval_field("current_sample", 0)
                _set_eval_field("message", "正在评测: 默认模型")

                try:
                    default_pipeline = get_pipeline()
                    runner = EvaluationRunner(default_pipeline)
                    orig_samples = runner.load_samples()
                    _set_eval_field("total_samples", len(orig_samples))
                    _set_eval_field("current_sample", 0)

                    metrics, cancelled, processed = _evaluate_pipeline_on_samples(
                        default_pipeline, orig_samples, _check_cancel_pause,
                    )
                    _set_eval_field("current_sample", processed)
                    if not cancelled:
                        AuditLogger.save_evaluation(db, metrics)
                    results["__default__"] = metrics
                    _set_eval_field("progress", 1)
                except Exception as e:
                    logger.error(f"默认模型评测失败: {e}")
                    results["__default__"] = {"error": str(e)}
            else:
                configs = db.query(LLMConfig).filter(LLMConfig.id.in_(model_ids)).all()
                if not configs:
                    _set_eval_field("error", "未找到有效的模型配置")
                    return
                _set_eval_field("total", len(configs))

                for i, c in enumerate(configs):
                    if _check_cancel_pause():
                        cancelled = True
                        break
                    label = f"{c.provider} / {c.model_name}"
                    _set_eval_field("current_model", label)
                    _set_eval_field("progress", i)
                    _set_eval_field("current_sample", 0)
                    _set_eval_field("total_samples", 0)
                    _set_eval_field("message", f"正在评测: {label} ({i + 1}/{len(configs)})")

                    try:
                        alt_pipeline = _build_pipeline_from_config(c)
                        runner = EvaluationRunner(alt_pipeline)
                        orig_samples = runner.load_samples()
                        _set_eval_field("total_samples", len(orig_samples))

                        metrics, cancelled, processed = _evaluate_pipeline_on_samples(
                            alt_pipeline, orig_samples, _check_cancel_pause,
                        )
                        _set_eval_field("current_sample", processed)
                        if cancelled:
                            break
                        metrics["model_id"] = c.id
                        metrics["model_label"] = label
                        metrics["provider"] = c.provider
                        metrics["model_name"] = c.model_name
                        AuditLogger.save_evaluation(db, metrics)
                        results[label] = metrics
                    except Exception as e:
                        logger.error(f"模型 {label} 评测失败: {e}")
                        results[label] = {"error": str(e), "model_id": c.id, "model_label": label}

                    _set_eval_field("progress", i + 1)

                db.commit()
        finally:
            db.close()

        # 构造返回
        if not model_ids:
            # 单模型默认模式
            if "__default__" in results:
                if "error" in results["__default__"]:
                    final = {"error": results["__default__"]["error"]}
                else:
                    final = results["__default__"]
            else:
                final = {"cancelled": True}
            if cancelled:
                final["cancelled"] = True
        else:
            final = {
                "models": results,
                "total_models": len(results),
                **({"cancelled": True} if cancelled else {}),
            }

        with _eval_lock:
            _eval_last_result = final

    except Exception as e:
        logger.exception("评测后台线程异常")
        with _eval_lock:
            _eval_last_result = {"error": f"评测异常: {str(e)}"}
        _set_eval_field("error", str(e))
    finally:
        _set_eval_field("running", False)
        _set_eval_field("paused", False)
        _set_eval_field("progress", _get_eval_field("total"))
        _set_eval_field(
            "message",
            "评测已取消" if cancelled else (
                "评测异常" if _get_eval_field("error") else "评测完成"
            ),
        )


@router.post("/run")
def run_evaluation(
    req: RunEvalRequest | None = None,
    _admin: User = Depends(require_user_admin),
    db: Session = Depends(get_db),
):
    """启动评测（后台线程执行，立即返回）。"""
    global _eval_worker_thread
    if _is_eval_running():
        raise HTTPException(status_code=409, detail="当前已有评测在运行中，请先停止或等待完成")

    model_ids = req.model_ids if req else None

    # 参数校验
    if model_ids:
        configs = db.query(LLMConfig).filter(LLMConfig.id.in_(model_ids)).all()
        if not configs:
            raise HTTPException(status_code=404, detail="未找到有效的模型配置")

    _eval_cancel_event.clear()
    _eval_pause_event.clear()
    _reset_eval_status("run")

    _eval_worker_thread = threading.Thread(
        target=_worker_run_evaluation,
        args=(model_ids,),
        daemon=True,
        name="eval-worker",
    )
    _eval_worker_thread.start()
    return {"status": "started", "message": "评测已启动，请通过 /eval-status 轮询状态", "mode": "run"}


# ──────────────────────────────────────────────────────────────────
# 历史 / 导出
# ──────────────────────────────────────────────────────────────────

@router.get("/history")
def get_evaluation_history(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_user_admin),
    limit: int = Query(10, ge=1, le=100),
):
    runs = AuditLogger.get_evaluation_history(db, limit=limit)
    return {
        "total": len(runs),
        "items": [
            {
                "id": r.id,
                "total_samples": r.total_samples,
                "true_positives": r.true_positives,
                "false_positives": r.false_positives,
                "true_negatives": r.true_negatives,
                "false_negatives": r.false_negatives,
                "precision": r.precision,
                "recall": r.recall,
                "f1_score": r.f1_score,
                "created_at": AuditLogger.format_utc(r.created_at),
            }
            for r in runs
        ],
    }


def _latency_summary(details) -> dict:
    """从已保存的逐条 details 重算延迟指标（兼容历史记录）。"""
    latencies = []
    if isinstance(details, list):
        for d in details:
            if isinstance(d, dict):
                try:
                    latencies.append(float(d.get("latency_ms") or 0.0))
                except (TypeError, ValueError):
                    pass
    if not latencies:
        return {"avg_latency_ms": 0.0, "p95_latency_ms": 0.0, "max_latency_ms": 0.0}
    latencies.sort()
    p95_idx = min(len(latencies) - 1, max(0, math.ceil(len(latencies) * 0.95) - 1))
    return {
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2),
        "p95_latency_ms": round(latencies[p95_idx], 2),
        "max_latency_ms": round(max(latencies), 2),
    }


@router.get("/results/{run_id}")
def get_evaluation_result(run_id: int, db: Session = Depends(get_db), _admin: User = Depends(require_user_admin)):
    run = db.query(EvaluationRun).filter_by(id=run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Evaluation run not found.")
    details = AuditLogger._safe_json_load(run.details_json)
    from evaluation.deepeval_runner import compute_by_category
    return {
        "id": run.id,
        "total": run.total_samples,
        "tp": run.true_positives,
        "fp": run.false_positives,
        "tn": run.true_negatives,
        "fn": run.false_negatives,
        "precision": run.precision,
        "recall": run.recall,
        "f1": run.f1_score,
        **_latency_summary(details),
        "details": details,
        "by_category": compute_by_category(details) if isinstance(details, list) else {},
        "created_at": AuditLogger.format_utc(run.created_at),
    }


@router.get("/export/{run_id}")
def export_evaluation_report(run_id: int, db: Session = Depends(get_db), _admin: User = Depends(require_user_admin)):
    """导出评测报告 JSON。"""
    run = db.query(EvaluationRun).filter_by(id=run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Evaluation run not found.")
    details = AuditLogger._safe_json_load(run.details_json)
    metrics = {
        "total": run.total_samples,
        "tp": run.true_positives,
        "fp": run.false_positives,
        "tn": run.true_negatives,
        "fn": run.false_negatives,
        "precision": run.precision,
        "recall": run.recall,
        "f1": run.f1_score,
        **_latency_summary(details),
        "details": details,
    }
    filename, content = DataExporter.export_evaluation_report(metrics)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )

"""Поиск необычных IP (Isolation Forest): то, что не описано правилами."""
import pandas as pd
from sklearn.ensemble import IsolationForest

MIN_IPS = 20


def features(events):
    return events.groupby("ip").agg(
        events=("ts", "size"),
        users=("user", "nunique"),
        paths=("path", "nunique"),
        error_share=("status", lambda s: float((s >= 400).mean())),
        failed_share=("action", lambda s: float((s == "login_failed").mean())),
        span_s=("ts", lambda s: (s.max() - s.min()).total_seconds()),
    )


def anomalies(events, top=5, seed=42):
    """IP с наибольшей аномальностью. Это подсказка аналитику, а не вердикт."""
    table = features(events) if not events.empty else pd.DataFrame()
    if len(table) < MIN_IPS:
        return []
    model = IsolationForest(n_estimators=200, random_state=seed).fit(table)
    table["score"] = -model.score_samples(table)
    return table.sort_values("score", ascending=False).head(top).round(3).reset_index().to_dict("records")

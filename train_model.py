from pathlib import Path
import random
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from url_features import extract_features

random.seed(42)
SAFE = ["https://www.wikipedia.org", "https://www.python.org", "https://www.sambalpuruniversity.in",
        "https://www.google.com", "https://www.microsoft.com"]
RISKY = ["http://192.168.1.10/login/verify", "http://secure-account-update.example.xyz",
         "http://bank-login-confirm.example.com", "http://xn--pple-43d.example/login",
         "http://free-prize-wallet.example.net/claim"]

def make_demo_data(n=1200):
    rows = []
    for i in range(n):
        if i % 2 == 0:
            base = random.choice(SAFE)
            url = base + ("/" + "news" * random.randint(0, 2) if random.random() < .35 else "")
            label = 0
        else:
            base = random.choice(RISKY)
            url = base + ("?id=" + str(random.randint(100,99999)) if random.random() < .6 else "")
            label = 1
        rows.append({**extract_features(url), "label": label})
    return pd.DataFrame(rows)

def main():
    dataset = Path("data/urls.csv")
    if dataset.exists():
        df = pd.read_csv(dataset)
        if "url" not in df.columns or "label" not in df.columns:
            raise ValueError("data/urls.csv must contain 'url' and 'label' columns (0=legitimate, 1=phishing).")
        rows = [{**extract_features(str(u)), "label": int(y)}
                for u, y in zip(df["url"], df["label"])]
        data = pd.DataFrame(rows)
        print("Training with supplied data/urls.csv")
    else:
        data = make_demo_data()
        print("WARNING: Training with synthetic demo data, not real-world phishing data.")
    X, y = data.drop(columns=["label"]), data["label"]
    if y.nunique() < 2:
        raise ValueError("Dataset must contain both labels: 0 and 1.")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y)
    model = RandomForestClassifier(n_estimators=200, max_depth=10,
                                   class_weight="balanced", random_state=42)
    model.fit(X_train, y_train)
    print(classification_report(y_test, model.predict(X_test), zero_division=0))
    Path("model").mkdir(exist_ok=True)
    joblib.dump(model, "model/phishing_model.pkl")
    print("Saved model to model/phishing_model.pkl")

if __name__ == "__main__":
    main()

import os, json
import pandas as pd
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import joblib

from features import extract_features, to_vector, FEATURE_NAMES

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.pkl")

PHISHING = [
    "http://paypal-secure-login.tk/verify/account?user=admin",
    "http://192.168.1.1/bankofamerica/login.php",
    "http://amazon-update-account.ml/signin?redirect=billing",
    "http://secure-apple-id.gq/update/password?token=abc123",
    "http://google-account-verify.xyz/auth?email=user@gmail.com",
    "http://login.paypal.com.phishing-site.tk/secure",
    "http://bankofamerica.account-verify.ml/login",
    "http://netflix-billing-update.site/account/payment",
    "http://appleid.apple.com.fake-domain.xyz/reset",
    "http://microsoft-account.support-center.tk/verify",
    "http://bit.ly/secure-bank-login-xyz",
    "http://secure.ebay.com.login-verify.gq/signin",
    "http://facebook-account-suspended.ml/recover",
    "http://instagram-verify-account.xyz/login?user=victim",
    "http://hdfc-netbanking-secure.tk/signin?session=new",
    "http://sbi-online-banking.ml/account/verify?otp=123456",
    "http://chase-bank-alert.gq/update/credentials",
    "http://dropbox-share.xyz/login?redirect=file12345",
    "http://linkedin-jobs-apply.site/signin?job=98765",
    "http://wellsfargo-online.tk/account/suspended",
    "http://paypal.com.account-login.xyz/verify?token=def",
    "http://secure.amazon.com.signin-update.ml/billing",
    "http://123.45.67.89/login/bank/india",
    "http://10.0.0.1/secure/signin?bank=hdfc",
    "http://update-your-paypal.com.verify.ml/confirm",
    "http://mybank-loginpage.ml/user/verify",
    "http://free-iphone-winner.xyz/claim?user=you",
    "http://covid-relief-fund.gq/apply?aadhaar=1234",
    "http://irs-refund-portal.tk/claim/tax?year=2024",
    "http://dhl-package-tracking.site/track?parcel=FAKE123",
    "http://fedex-delivery-failed.ml/reschedule?order=456",
    "http://zoom-meeting-invite.xyz/join?meetingid=789",
    "http://support-apple-id.gq/unlock?device=iphone",
    "http://google-docs-share.tk/open?doc=important_file",
    "http://microsoft-office365.ml/login?redirect=email",
    "http://steam-free-games.xyz/claim?steamid=abc",
    "http://crypto-wallet-restore.site/seed?wallet=btc",
    "http://bank-kyc-update.tk/submit?customer=12345",
    "http://prize-winner-click.ml/claim?ticket=9999",
    "http://verify-your-aadhaar.gq/update?uid=xxxx",
    "http://amaz0n-deals.click/offer?item=123",
    "http://g00gle-security.site/verify?acct=user",
    "http://micosoft-support.xyz/fix?ticket=abc",
    "http://paypai-confirm.tk/billing?id=99",
    "http://netf1ix-account.ml/password/reset",
]

SAFE = [
    "https://www.google.com/search?q=phishing+detection",
    "https://www.amazon.in/dp/B09XYZ123",
    "https://github.com/user/repo/blob/main/README.md",
    "https://stackoverflow.com/questions/12345/detect-phishing",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://www.bbc.com/news/technology-12345678",
    "https://www.reuters.com/technology/cybersecurity",
    "https://www.linkedin.com/in/johndoe",
    "https://twitter.com/openai/status/12345",
    "https://www.facebook.com/groups/pythondevelopers",
    "https://www.instagram.com/p/ABC123/",
    "https://web.whatsapp.com",
    "https://www.netflix.com/browse",
    "https://www.microsoft.com/en-us/microsoft-365",
    "https://appleid.apple.com/account/manage",
    "https://www.paypal.com/in/home",
    "https://www.ebay.com/itm/123456789",
    "https://dropbox.com/sh/abc123/xyz",
    "https://zoom.us/j/123456789",
    "https://meet.google.com/abc-defg-hij",
    "https://www.icicibank.com/personal-banking",
    "https://onlinesbi.sbi/sbijava/online.htm",
    "https://www.chase.com/digital/online-banking",
    "https://www.wellsfargo.com/online-banking/login/",
    "https://bankofamerica.com/online-banking/overview/",
    "https://www.irs.gov/refunds",
    "https://www.fedex.com/en-us/tracking.html",
    "https://www.dhl.com/in-en/home/tracking.html",
    "https://steamcommunity.com/id/username",
    "https://coinbase.com/dashboard",
    "https://uidai.gov.in/my-aadhaar/",
    "https://www.irctc.co.in/nget/train-search",
    "https://digilocker.gov.in/dashboard",
    "https://www.flipkart.com/mobiles",
    "https://www.myntra.com/men-shirts",
    "https://www.zomato.com/bangalore",
    "https://swiggy.com/restaurants",
    "https://www.naukri.com/jobs",
    "https://www.indiamart.com/proddetail",
    "https://www.makemytrip.com/flights",
    "https://www.redbus.in/bus-tickets",
    "https://www.paytm.com/recharge",
]

def train():
    print("Building dataset...")
    rows = []
    for url in PHISHING:
        rows.append(to_vector(extract_features(url)) + [1])
    for url in SAFE:
        rows.append(to_vector(extract_features(url)) + [0])

    df = pd.DataFrame(rows, columns=FEATURE_NAMES + ["label"])
    print(f"  Samples: {len(df)}  phishing={int(df['label'].sum())}  safe={len(df)-int(df['label'].sum())}")

    X = df[FEATURE_NAMES].values
    y = df["label"].values
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    model = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.1,
        subsample=0.8, colsample_bytree=0.8,
        eval_metric="logloss", random_state=42
    )
    print("Training XGBoost...")
    model.fit(X_tr, y_tr)

    acc = accuracy_score(y_te, model.predict(X_te))
    print(f"Accuracy: {acc*100:.1f}%")
    print(classification_report(y_te, model.predict(X_te), target_names=["Safe", "Phishing"]))

    joblib.dump(model, MODEL_PATH)
    print(f"Model saved -> {MODEL_PATH}")

if __name__ == "__main__":
    train()

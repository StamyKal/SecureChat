SecureChat — Distributed Secure Messaging System

SecureChat is a distributed, end-to-end encrypted messaging application developed in Python using RabbitMQ as an intermediate message broker. Created as a lab project for the Distributed Systems course (CEID, University of Patras), it demonstrates secure client-broker communication, cryptographic key exchange, and asynchronous/synchronous message routing.

Architecture & Security Model

The system follows a Client–Broker architecture where users never communicate directly; instead, all traffic is routed and validated through an intermediate broker (MSGBroker.py):
• Double-Layer Encryption (E2EE + Broker Validation):
	1. The sender encrypts the message payload using the recipient's RSA public key to ensure end-to-end confidentiality.
	2. The resulting ciphertext and metadata are encrypted again using the Broker's public key, allowing the broker to decrypt the outer layer, verify user authenticity/validity, and relay the inner encrypted payload to the intended recipient without ever reading the message content.
• Key Management & Authentication:
	• Generates RSA-2048 key pairs upon registration, encrypting private keys locally with a user-defined passphrase (PKCS#8).
	• Supports automated public key discovery and exchange via the broker when a sender does not locally hold the recipient's key.
• Communication Modes (Persistent vs. Transient):
	• 1-to-1 Messaging: Supports both persistent (queued in user inboxes with read acknowledgments SendAck) and transient delivery.
	• Topic-Based Notifications (Pub/Sub): Users can publish and subscribe to custom themes/dashboards. Persistent topics maintain a JSON-based history queue of the last 50 messages for newly subscribed users, while transient topics deliver real-time messages only to active subscribers.
	• Automated Group Routing: Users are automatically assigned to Odd or Even groups based on their username hash, receiving group-specific persistent or transient broadcasts.

Tech Stack

• Language: Python 3
• Message Broker: RabbitMQ (pika AMQP client)
• Cryptography: RSA-2048, Cryptographic Hashing (cryptography / OpenSSL)
• Storage: Local JSON history logs & PEM keystores

Prerequisites

1. Python 3.8+
2. RabbitMQ Server installed and running locally on the default port (5672).
3. Required Python dependencies (e.g., pika, cryptography):bash
pip install pika cryptography
Χρησιμοποιήστε τον κώδικα με προσοχή.

Usage & Execution Order

Important: You must start the message broker before launching any client instances so that exchanges, queues, and authentication listeners are properly initialized.

1. Start the Message Broker

Open a terminal and run:
bash
python MSGBroker.py
Χρησιμοποιήστε τον κώδικα με προσοχή.

2. Start the Client Application

Open one or more separate terminals for each user and run:
bash
python Client.py
Χρησιμοποιήστε τον κώδικα με προσοχή.

3. Available Client Actions

• New User: Register a username, password, and secret passphrase to generate your RSA key pair and register with the broker.
• Login: Authenticate credentials via the broker and unlock your private key to read pending inbox messages.
• Main Menu:
	1. Send a 1-to-1 encrypted message (Persistent or Transient)
	2. Create a Topic Notification (Persistent or Transient)
	3. Browse & subscribe to available themes
	4. View group notifications (Odd / Even group routing)
	5. Read Inbox & send read receipts (ACKs)

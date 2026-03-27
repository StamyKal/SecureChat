import asyncio
import uuid
from logging import shutdown

import aio_pika
import argon2
import pika
from Cryptodome.Signature import pss
from Cryptodome.Hash import SHA256
from Cryptodome.PublicKey   import RSA
from Cryptodome.Hash        import TupleHash128
from Cryptodome.Random      import get_random_bytes
from Cryptodome.Cipher      import AES, PKCS1_OAEP
from argon2 import PasswordHasher, exceptions
from argon2.exceptions import VerifyMismatchError

import MSGBroker
from pathlib import Path
import json
import base64

ph = PasswordHasher()
active_subscriptions = []
current_theme=[]

#Helper functions
def Encrypted_Payload(payload):
    session_key = get_random_bytes(16)
    encoded_payload = json.dumps(payload).encode()
    cipher_aes_broker = AES.new(session_key, AES.MODE_GCM)
    ciphertext_broker, tag_broker = cipher_aes_broker.encrypt_and_digest(encoded_payload)
    nonce = cipher_aes_broker.nonce
    msgBrokerPK = RSA.import_key(Path("Entities/msgbroker/msgrsa_public.pem").read_bytes())
    cipher_rsa = PKCS1_OAEP.new(msgBrokerPK)
    encrypted_session_key = cipher_rsa.encrypt(session_key)

    return encrypted_session_key,nonce,tag_broker,ciphertext_broker
async def async_input(prompt: str) -> str:
    return await asyncio.get_event_loop().run_in_executor(None, input, prompt)
async def read_history(theme):
    history_file = Path(f"Entities/msgbroker/history/{theme}_history.json")
    if not history_file.exists():
        print("No previous history found.")
        return

    print("--- History from File ---")
    with open(history_file, "r") as f:
        for line in f:
            data = json.loads(line.strip())
            print(f"[PAST] {data['from']}: {data['content']}")
    print("------------------------")
async def shutdown():
    print("starting Cleanup")
    for task in active_subscriptions:
        if not task.done():
            task.cancel()
    await asyncio.gather(*active_subscriptions, return_exceptions=True)
    active_subscriptions.clear()
    print("[DEBUG] Subscriptions closed.")


#menu for client
async def first_menu():
    pre_login_menu = {
        '1': "New User",
        '2': "Login",
        '3': "Exit",
    }
    while True:
        print("\n--- Welcome to SecureChat ---")
        for key in sorted(pre_login_menu.keys()):
            print(f"{key}. {pre_login_menu[key]}")
        selection = (await async_input("Please Select: ")).strip()
        if selection == '1':
            new_username, new_hiddenInboxQueue, new_RSA_public_key = await NewClient()
            await RegistrationToBlocker(new_username, new_hiddenInboxQueue, new_RSA_public_key)
        elif selection == '2':
            print("[DEBUG] Attempting Login...")
            user = await Login()
            if user:
                await app_menu(user)
            else:
                print("[ERROR] Login failed.")
        elif selection == '3':
            print("Exiting..... Goodbye!")
            await shutdown()
            break
        else:
            print("Unknown Option Selected!")
async def app_menu(user):
    auth_menu = {
        '1': "Send a message",
        '2': "Create Notification",
        '3': "See available themes",
        '4': "See your groups Notifications",
        '5': "Read Inbox",
        '6': "Logout",
    }
    print("Read the inbox.")
    await ReadInbox(user)

    while True:
        print(f"\n--- Main Menu (User: {user}) ---")
        for key in sorted(auth_menu.keys()):
            print(f"{key}. {auth_menu[key]}")

        selection = (await async_input("Please Select: ")).strip()

        sender = user
        if selection == '1':

            receiver = (await async_input("Receiver username: ")).strip()
            await SendMessage(sender, receiver)
        elif selection == '2':
            theme = await async_input("Give the theme: ")
            theme = theme.strip()
            com_type = await async_input("Persistant or Transient: ")
            await CreateNotify(sender,theme, com_type)
        elif selection == '3':
            await AvaliableThemes(sender)
        elif selection == '4':

            await DecideGroup(user)
        elif selection == '5':
            await ReadInbox(user)
        elif selection == '6':
            print(f"Logging out {user}...")
            break
        else:
            print("Unknown Option Selected!")

#functions for creatinn new Client
async def RegistrationToBlocker(new_username, new_hiddenInboxQueue, new_RSA_public_key):
    # encryprt the key with the brokers
    with open("Entities/msgbroker/msgrsa_public.pem", "rb") as f:
        msgBrokerPK = RSA.import_key(f.read())

    payload = {
        "myName": new_username,
        "myPK": base64.b64encode(new_RSA_public_key).decode("ascii"),
        "myQueue": new_hiddenInboxQueue
    }

    payload_json = json.dumps(payload).encode("utf-8")

    aes_key = get_random_bytes(32)  # AES-256
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(payload_json)

    cipher_rsa = PKCS1_OAEP.new(msgBrokerPK)
    encrypted_aes_key = cipher_rsa.encrypt(aes_key)

    final_payload = {
        "type": "Sinq up for new user",
        "key": base64.b64encode(encrypted_aes_key).decode("ascii"),
        "nonce": base64.b64encode(cipher_aes.nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "data": base64.b64encode(ciphertext).decode("ascii")
    }
    final_payload_bytes = json.dumps(final_payload).encode("utf-8")

    queue_name="registration_requests"
    connection, channel,queue = await MSGBroker.ConnectToMQ(queue_name)

    await channel.default_exchange.publish(
        aio_pika.Message(
            body=final_payload_bytes,
            delivery_mode=aio_pika.DeliveryMode.PERSISTENT
        ),
        routing_key=queue_name
    )

    print("[DEBUG] Registration request sent to broker via RabbitMQ")
    await connection.close()
async def NewClient():
    #generation of pub and pem key pair
    print("[DEBUG] Starting RSA key generation process")

    secret_code = input("Give me your secret code to generate pub and pem keys: ")
    print("[DEBUG] Secret code received (hidden)")

    # Generate RSA key pair
    new_RSA_key_pair = RSA.generate(2048)
    print("[DEBUG] RSA key pair generated (2048 bits)")

    # Export encrypted private key
    encrypted_RSA_key_pair = new_RSA_key_pair.export_key(
        passphrase=secret_code,
        pkcs=8,
        protection="scryptAndAES128-CBC",
        prot_params={'iteration_count': 131072}
    )
    print("[DEBUG] Encrypted RSA private key exported (PKCS#8, scrypt + AES-128)")

    # Export raw private & public keys
    new_RSA_private_key = new_RSA_key_pair.export_key()
    new_RSA_public_key = new_RSA_key_pair.publickey().export_key()

    print(f"[DEBUG] Private key size: {len(new_RSA_private_key)} bytes")
    print(f"[DEBUG] Public key size: {len(new_RSA_public_key)} bytes")

    # Generate public username hash
    PublicKeyHash = TupleHash128.new(digest_bytes=8)
    PublicKeyHash.update(new_RSA_public_key)
    new_username = PublicKeyHash.hexdigest()

    print(f"[DEBUG] Generated public username hash: {new_username}")

    # Generate hidden inbox queue hash
    PrivateKeyHash = TupleHash128.new(digest_bytes=32)
    PrivateKeyHash.update(new_RSA_private_key)
    new_hiddenInboxQueue = PrivateKeyHash.hexdigest()

    print(f"[DEBUG] Generated hidden inbox queue hash: {new_hiddenInboxQueue}")

    #give login password
    login_password=input("Give me the login password:")

    # file config
    base_dir = Path("Entities") / new_username
    base_dir.mkdir(parents=True, exist_ok=True)

    # Write files
    (base_dir / "rsa_key.bin").write_bytes(encrypted_RSA_key_pair)
    print(f"[DEBUG] Encrypted private key written to {base_dir / 'rsa_key.bin'}")

    (base_dir / "rsa_private.pem").write_bytes(new_RSA_private_key)
    print(f"[DEBUG] Private key written to {base_dir / 'rsa_private.pem'}")

    (base_dir / "rsa_public.pem").write_bytes(new_RSA_public_key)
    print(f"[DEBUG] Public key written to {base_dir / 'rsa_public.pem'}")

    (base_dir / "rsa_username.txt").write_text(new_username)
    print(f"[DEBUG] Username hash written to {base_dir / 'rsa_username.txt'}")

    (base_dir / "rsa_userqueue.txt").write_text(new_hiddenInboxQueue)
    print(f"[DEBUG] User queue hash written to {base_dir / 'rsa_userqueue.txt'}")


    hashcode=ph.hash(login_password)
    (base_dir / "login_pass.txt").write_text(hashcode)
    print("password has been inserted")

    #secret code for passphrase--> hash it first
    hashing=ph.hash(secret_code)
    (base_dir / "passphrase.txt").write_text(hashing)


    print("[DEBUG] RSA key setup completed successfully")
    return new_username, new_hiddenInboxQueue, new_RSA_public_key


async def Login():
    username=await async_input("Enter your username: ")
    password=await async_input("Enter your password: ")

    user_credentials={
        "Username":username,
        "Password":password
    }

    #κοινο να mpei se synarthsh pio panw
    encrypted_session_key,nonce,tag_broker,ciphertext_broker=Encrypted_Payload(user_credentials)

    payloadForBroker = {
        "type": "Login User",
        "key": base64.b64encode(encrypted_session_key).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "tag": base64.b64encode(tag_broker).decode("utf-8"),
        "data": base64.b64encode(ciphertext_broker).decode("utf-8")
    }

    queue_name = "registration_requests"
    connection, channel, queue = await MSGBroker.ConnectToMQ(queue_name)
    await channel.default_exchange.publish(
        aio_pika.Message(
            body=json.dumps(payloadForBroker).encode(),
            delivery_mode=aio_pika.DeliveryMode.PERSISTENT
        ),
        routing_key="registration_requests"
    )
    print("[CLIENT] Wait for Login...")
    return username

async def SendMessage(user_sender,user_receiver):
    session_key=get_random_bytes(16)

    user_key=await async_input("do you have the receivers public key[0 if you have it/1 if you dont]:")

    if user_key== "0":
        # give me again the passphrase
        passph= await async_input("Enter the passphrase:")
        payloadForBroker = None

        with open(f"Entities/{user_sender}/passphrase.txt", "r") as f:
            stored_hash = f.read().strip()

        try:
            ph.verify(stored_hash, passph)
            print("Success")
            message = await async_input("Write the message:")
            theme = await async_input("Give the theme:")

            # give the file that you have

            cipher_aes = AES.new(session_key, AES.MODE_GCM)
            ciphertext, tag = cipher_aes.encrypt_and_digest(json.dumps({
                "from": user_sender,
                "to": user_receiver,
                "theme": theme,
                "msg": message
            }).encode())
            print("passed the ciphetext")

            # create the signature
            private_key_path = Path("Entities") / user_sender / "rsa_private.pem"
            sender_private_key = RSA.import_key(private_key_path.read_bytes())
            print("passed the import")
            hash = SHA256.new(ciphertext)
            signature = pss.new(sender_private_key).sign(hash)

            receiver_pub_path = Path("Entities") / user_sender / f"{user_receiver}_public.pem"
            msgPK = RSA.import_key(receiver_pub_path.read_bytes())
            cipher = PKCS1_OAEP.new(msgPK)
            encryption = cipher.encrypt(session_key)

            payload = {
                "key": base64.b64encode(encryption).decode("utf-8"),
                "nonce": base64.b64encode(cipher_aes.nonce).decode("utf-8"),
                "data": base64.b64encode(ciphertext).decode("utf-8"),
                "tag": base64.b64encode(tag).decode("utf-8"),
                "signature": base64.b64encode(signature).decode("utf-8")
            }

            # send to broker for checking
            print("Checking message....")
            checking_tuple = {
                "senderName": user_sender,
                "receiverName": user_receiver,
                "msgTheme": theme,
                "msgBody": payload
            }
            encrypted_session_key, nonce, tag_broker, ciphertext_broker = Encrypted_Payload(
                checking_tuple)

            payloadForBroker = {
                "type": "MESSAGE_RELAY",
                "key": base64.b64encode(encrypted_session_key).decode("utf-8"),
                "nonce": base64.b64encode(nonce).decode("utf-8"),
                "tag": base64.b64encode(tag_broker).decode("utf-8"),
                "data": base64.b64encode(ciphertext_broker).decode("utf-8")
            }
        except argon2.exceptions.VerificationError:
            print("Verification failed (Mismatch or Invalid Format)")
        except Exception as e:
            print(f"An unexpected error occurred: {type(e).__name__} - {e}")
    else:
        #i dont have the receivers key
        request= {
            "target": user_receiver,
            "sender": user_sender
        }
        encrypted_session_key, nonce, tag_broker, ciphertext_broker = Encrypted_Payload(request)

        payloadForBroker = {
            "type": "Receiver's key",
            "key": base64.b64encode(encrypted_session_key).decode("utf-8"),
            "nonce": base64.b64encode(nonce).decode("utf-8"),
            "tag": base64.b64encode(tag_broker).decode("utf-8"),
            "data": base64.b64encode(ciphertext_broker).decode("utf-8")
        }
        print(f"[INFO] Request for {user_receiver}'s Public Key sent to Broker.")


    queue_name = "registration_requests"
    connection, channel, queue = await MSGBroker.ConnectToMQ(queue_name)
    await channel.default_exchange.publish(
        aio_pika.Message(
            body=json.dumps(payloadForBroker).encode(),
            delivery_mode=aio_pika.DeliveryMode.PERSISTENT
        ),
        routing_key="registration_requests"
    )
    print("[CLIENT] Message sent to broker")

#read the inbox and after read send automatically ack message
async def SendAck(target,theme,msg,username):
    session_key = get_random_bytes(16)


    cipher_aes = AES.new(session_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(json.dumps({
        "from": username,
        "to": target,
        "theme": f"RE: {theme}",
        "msg": msg
    }).encode())

    private_key_path = Path("Entities") / username / "rsa_private.pem"
    sender_private_key = RSA.import_key(private_key_path.read_bytes())
    signature = pss.new(sender_private_key).sign(SHA256.new(ciphertext))

    receiver_pub_path = Path("Entities") / username / f"{target}_public.pem"
    if not receiver_pub_path.exists():
        #send the key
        request = json.dumps({
            "target": target,
            "sender": username
        }).encode()

        encrypted_session_key, cipher_aes_broker, tag_broker, ciphertext_broker = Encrypted_Payload(request)
        payloadForBroker = {
            "type": "Receiver's key",
            "key": base64.b64encode(encrypted_session_key).decode("utf-8"),
            "nonce": base64.b64encode(cipher_aes_broker.nonce).decode("utf-8"),
            "tag": base64.b64encode(tag_broker).decode("utf-8"),
            "data": base64.b64encode(ciphertext_broker).decode("utf-8")
        }
        queue_name = "registration_requests"
        connection, channel, queue = await MSGBroker.ConnectToMQ(queue_name)
        await channel.default_exchange.publish(
            aio_pika.Message(
                body=json.dumps(payloadForBroker).encode(),
                delivery_mode=aio_pika.DeliveryMode.PERSISTENT
            ),
            routing_key="registration_requests"
        )
        return

    msgPK = RSA.import_key(receiver_pub_path.read_bytes())
    encryption = PKCS1_OAEP.new(msgPK).encrypt(session_key)

    payload = {
        "key": base64.b64encode(encryption).decode("utf-8"),
        "nonce": base64.b64encode(cipher_aes.nonce).decode("utf-8"),
        "data": base64.b64encode(ciphertext).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
        "signature": base64.b64encode(signature).decode("utf-8")
    }
    checking_tuple = {
        "senderName": username,
        "receiverName": target,
        "msgTheme": "RECEIPT",
        "msgBody": payload
    }

    enc_session_broker,cipher_broker, tag_broker, ct_broker = Encrypted_Payload(checking_tuple)

    payloadForBroker = {
        "type": "MESSAGE_RELAY",
        "key": base64.b64encode(enc_session_broker).decode("utf-8"),
        "nonce": base64.b64encode(cipher_broker.nonce).decode("utf-8"),
        "tag": base64.b64encode(tag_broker).decode("utf-8"),
        "data": base64.b64encode(ct_broker).decode("utf-8")
    }


    connection, channel, _ = await MSGBroker.ConnectToMQ("registration_requests")
    await channel.default_exchange.publish(
        aio_pika.Message(body=json.dumps(payloadForBroker).encode(),
                         delivery_mode=aio_pika.DeliveryMode.PERSISTENT),
        routing_key="registration_requests"
    )
    print(f"[CLIENT] Ack for '{theme}' sent.")
async def  ReadInbox(username):
    queue_file_path = Path("Entities") / username / "rsa_userqueue.txt"
    userqueue=queue_file_path.read_text().strip()

    connection,channel,queue=await MSGBroker.ConnectToMQ(userqueue)
    print(f"\n--- Inbox για τον χρήστη {username} ---")
    passph = (await async_input("Enter the passphrase: ")).strip()

    with open(f"Entities/{username}/passphrase.txt", "r") as f:
        stored_hash = f.read().strip()

    try:
        ph.verify(stored_hash, passph)
        private_key_path = Path("Entities") / username / "rsa_private.pem"
        client_private_key = RSA.import_key(private_key_path.read_bytes())
        cipher_rsa = PKCS1_OAEP.new(client_private_key)

        messages_unread=0
        while True:
            try:
                message= await queue.get(timeout=1.5)
            except aio_pika.exceptions.QueueEmpty:
                break
            async with message.process():
                messages_unread +=1
                payload=json.loads(message.body.decode())
                encrypted_aes_key = base64.b64decode(payload["key"])
                session_key = cipher_rsa.decrypt(encrypted_aes_key)
                cipher_aes = AES.new(
                    session_key,
                    AES.MODE_GCM,
                    nonce=base64.b64decode(payload["nonce"])
                )

                decrypted_data = cipher_aes.decrypt_and_verify(
                    base64.b64decode(payload["data"]),
                    base64.b64decode(payload["tag"])
                )

                decrypted_str = decrypted_data.decode()
                msg_content = json.loads(decrypted_str)

                if isinstance(msg_content, str):
                    try:
                        msg_content = json.loads(msg_content)
                    except:
                        pass

                current_theme = msg_content.get('theme', 'No Theme')

                print(f"\n[Μήνυμα {messages_unread}]")
                print(f"Από: {msg_content['from']}")
                print(f"Θέμα: {msg_content['theme']}")
                print(f"Μήνυμα: {msg_content['msg']}")

                #επιστρεφει μνμ επιβεβαιωσης
                target=msg_content['from']
                theme=msg_content['theme']
                msg= "The user received the message"

                if not current_theme.startswith("RE:"):
                    await SendAck(target, theme, msg, username)

        if messages_unread == 0:
            print("Το Inbox είναι άδειο.")
        else:
            print(f"\nΣύνολο: {messages_unread} νέα μηνύματα.")


    except argon2.exceptions.VerificationError:
        print("Verification failed (Mismatch or Invalid Format)")
    except Exception as e:
        print(f"Σφάλμα κατά την ανάγνωση: {e}")


#Persistant Transient Notification
async def CreateNotify(username,theme,comtype):
    notification= await async_input("Type your notification message: ")
    new_theme= await async_input("Is that an new theme? [y/n]: ")

    if new_theme == "y":
        description =await async_input("Give a description to these theme: ")
    else:
        description=None

    Notification={
        "UserName" : username,
        "theme": theme,
        "notification msg": notification,
        "communication Type": comtype,
        "description": description
    }
    enc_session_broker, nonce, tag_broker, ct_broker = Encrypted_Payload(Notification)

    payloadForBroker = {
        "type": "Send Notification",
        "key": base64.b64encode(enc_session_broker).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "tag": base64.b64encode(tag_broker).decode("utf-8"),
        "data": base64.b64encode(ct_broker).decode("utf-8")
    }


    connection, channel, _ = await MSGBroker.ConnectToMQ("registration_requests")
    if comtype == "Persistant":
        await channel.default_exchange.publish(
            aio_pika.Message(body=json.dumps(payloadForBroker).encode(),
                            delivery_mode=aio_pika.DeliveryMode.PERSISTENT),
            routing_key="registration_requests"
        )
    else:
        await channel.default_exchange.publish(
            aio_pika.Message(
                body=json.dumps(payloadForBroker).encode(),
                delivery_mode=aio_pika.DeliveryMode.NOT_PERSISTENT  # Changed from PERSISTENT
            ),
            routing_key="registration_requests"
        )
    print(f"[CLIENT] Your notification is sent to broker.")
async def Subscribe_Transient(theme,username):
    queue_name = "registration_requests"
    connection, channel, _ = await MSGBroker.ConnectToMQ(queue_name)
    exchange = await channel.declare_exchange(
        name=f"{theme}_Transient",
        type=aio_pika.ExchangeType.FANOUT,
        durable=False
    )
    queue = await channel.declare_queue(
        name=f"{theme}_{username}_transient",
        durable=False,
        auto_delete=True
    )

    await queue.bind(exchange)
    print(f"[*] Subscribed to theme: {theme}. Waiting for notifications...")
    try:
        async with queue.iterator() as queue_iter:
            async for message in queue_iter:
                async with message.process():
                    data = json.loads(message.body.decode())
                    print(f"\n[NOTIFICATION - {theme}]")
                    print(f"From: {data['from']}")
                    print(f"Message: {data['content']}")
    finally:
        await connection.close()
async def Subscribe(theme,username):
    queue_name = "registration_requests"
    connection, channel, _ = await MSGBroker.ConnectToMQ(queue_name)
    exchange = await channel.declare_exchange(
        name=f"{theme}_Persistant",
        type=aio_pika.ExchangeType.FANOUT,
        durable=True
    )

    await read_history(theme)

    queue = await channel.declare_queue(
        name=f"{theme}_{username}_persistant",
        durable=True
    )
    await queue.bind(exchange)
    print(f"[*] Subscribed to theme: {theme}. Waiting for notifications...")
    try:
        async with queue.iterator() as queue_iter:
            async for message in queue_iter:
                async with message.process():
                    data = json.loads(message.body.decode())
                    msg_type = message.headers.get("type", "Unknown")

                    print(f"\n[NOTIFICATION - {theme} ({msg_type})]")
                    print(f"From: {data['from']}")
                    print(f"Message: {data['content']}")
    finally:
        await connection.close()
async def AvaliableThemes(username):
    broker_groups=Path("Entities/msgbroker/groups/")
    if not broker_groups.exists():
        print("Not avaliable themes \n")
        return

    print("Avaliable themes \n")
    for filepath in broker_groups.glob("*.txt"):
        theme_name = filepath.stem
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                lines = f.readlines()
                if len(lines) >= 2:
                    description = lines[1].replace("#The description of the theme is ", "").strip()
                    print(f"Θέμα: {theme_name}")
                    print(f"Περιγραφή: {description}")
                    print("-" * 30)
        except Exception as e:
            print(f"Σφάλμα κατά την ανάγνωση του {theme_name}: {e}")

    selection=await async_input("do you want to select a theme[n/y]")
    if selection == "y":
        themes_selected= await async_input("select the theme/s you like. Themes must be seperated by comma: ")
        selected_themes_list = [theme.strip() for theme in themes_selected.split(',') if theme.strip()]
        for theme in selected_themes_list:
            t1 = asyncio.create_task(Subscribe(theme,username))
            t2 = asyncio.create_task(Subscribe_Transient(theme,username))
            active_subscriptions.extend([t1, t2])
            current_theme.append(theme)

#Subscription based on the username
async def AutoSubEvenUser(username):
        queue_name = "registration_requests"
        connection, channel, _ = await MSGBroker.ConnectToMQ(queue_name)
        exchange = await channel.declare_exchange(
            name= "evenGroup",
            type=aio_pika.ExchangeType.FANOUT,
            durable=False
        )
        theme ="theme"
        queue = await channel.declare_queue(name=f"{theme}_{username}_Even",
        durable=False,
        auto_delete=True)
        await queue.bind(exchange)
        print(f"[*] Subscribed to queue: evenGroup. Waiting for notifications...")
        try:
            async with queue.iterator() as queue_iter:
                async for message in queue_iter:
                    async with message.process():
                        data = json.loads(message.body.decode())
                        print(f"\n[NOTIFICATION - evenGroup]")
                        print(f"From: {data['from']}")
                        print(f"Message: {data['content']}")
        finally:
            await connection.close()
async def AutoSubOddUser(username):

        queue_name = "registration_requests"
        connection, channel, _ = await MSGBroker.ConnectToMQ(queue_name)
        exchange = await channel.declare_exchange(
            name="oddGroup",
            type=aio_pika.ExchangeType.FANOUT,
            durable=True
        )

        await read_history("theme")
        theme ="theme"
        queue = await channel.declare_queue(name=f"{theme}_{username}_Odd",
        durable=True)
        await queue.bind(exchange)
        print(f"[*] Subscribed to queue: oddGroup. Waiting for notifications...")
        try:
            async with queue.iterator() as queue_iter:
                async for message in queue_iter:
                    async with message.process():
                        data = json.loads(message.body.decode())
                        print(f"\n[NOTIFICATION - oddGroup]")
                        print(f"From: {data['from']}")
                        print(f"Message: {data['content']}")
        finally:
            await connection.close()
async def SendOdd(username):
    notification =await async_input("Type your notification message: ")
    Notification = {
        "UserName": username,
        "notification msg": notification,
        "theme": "theme",
        "communication Type": "Persistant",
        "special":"Odd"
    }

    session_key_broker = get_random_bytes(16)
    cipher_broker = AES.new(session_key_broker, AES.MODE_GCM)
    ct_broker, tag_broker = cipher_broker.encrypt_and_digest(json.dumps(Notification).encode())

    msgBrokerPK = RSA.import_key(Path("Entities/msgbroker/msgrsa_public.pem").read_bytes())
    enc_session_broker = PKCS1_OAEP.new(msgBrokerPK).encrypt(session_key_broker)

    payloadForBroker = {
        "type": "Send Notification",
        "key": base64.b64encode(enc_session_broker).decode("utf-8"),
        "nonce": base64.b64encode(cipher_broker.nonce).decode("utf-8"),
        "tag": base64.b64encode(tag_broker).decode("utf-8"),
        "data": base64.b64encode(ct_broker).decode("utf-8")
    }

    connection, channel, _ = await MSGBroker.ConnectToMQ("registration_requests")

    await channel.default_exchange.publish(
          aio_pika.Message(body=json.dumps(payloadForBroker).encode(),
                           delivery_mode=aio_pika.DeliveryMode.PERSISTENT),
          routing_key="registration_requests"
    )
async def SendEven(username):
    notification = await async_input("Type your notification message: ")
    Notification = {
        "UserName": username,
        "notification msg": notification,
        "theme": "theme",
        "communication Type": "Transient",
        "special": "Even"
    }

    session_key_broker = get_random_bytes(16)
    cipher_broker = AES.new(session_key_broker, AES.MODE_GCM)
    ct_broker, tag_broker = cipher_broker.encrypt_and_digest(json.dumps(Notification).encode())

    msgBrokerPK = RSA.import_key(Path("Entities/msgbroker/msgrsa_public.pem").read_bytes())
    enc_session_broker = PKCS1_OAEP.new(msgBrokerPK).encrypt(session_key_broker)

    payloadForBroker = {
        "type": "Send Notification",
        "key": base64.b64encode(enc_session_broker).decode("utf-8"),
        "nonce": base64.b64encode(cipher_broker.nonce).decode("utf-8"),
        "tag": base64.b64encode(tag_broker).decode("utf-8"),
        "data": base64.b64encode(ct_broker).decode("utf-8")
    }

    connection, channel, _ = await MSGBroker.ConnectToMQ("registration_requests")

    await channel.default_exchange.publish(
        aio_pika.Message(body=json.dumps(payloadForBroker).encode(),
                         delivery_mode=aio_pika.DeliveryMode.NOT_PERSISTENT),
        routing_key="registration_requests"
    )
async def DecideGroup(username):
    user_int = int(username,16)
    sellection = await async_input("Do you want to send a notification[n/y]: ")
    if user_int % 2 != 0:

        if sellection == "y":
            await SendOdd(username)
        task = asyncio.create_task(AutoSubOddUser(username))
        active_subscriptions.append(task)
    else:
        if sellection == "y":
            await SendEven(username)
        task = asyncio.create_task(AutoSubEvenUser(username))
        active_subscriptions.append(task)



# execute the file client on it own
async def main():
    print("[DEBUG] Starting SecureChat Client...")
    menu_task = asyncio.create_task(first_menu())
    try:
        await menu_task
    except asyncio.CancelledError:
        pass
    finally:
        print("[DEBUG] Client shutting down...")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
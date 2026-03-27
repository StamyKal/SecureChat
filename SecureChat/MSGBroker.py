from pyexpat.errors import messages

import argon2
import pika
from Cryptodome.Signature import pss
from Cryptodome.Hash import SHA256
from Cryptodome.PublicKey   import RSA
from Cryptodome.Hash        import TupleHash128
from Cryptodome.Random      import get_random_bytes
from Cryptodome.Cipher      import AES, PKCS1_OAEP
import base64
from pathlib import Path
import aio_pika
import base64, json
from argon2 import PasswordHasher, exceptions
from argon2.exceptions import VerifyMismatchError
import asyncio


ph = PasswordHasher()
#helper functions
def FileCredentials():
    entity_name = "msgbroker"
    base_dir = Path("Entities") / entity_name
    base_dir.mkdir(parents=True, exist_ok=True)
    USERS_FILE = base_dir / "DictionaryOfUsers.txt"

    return base_dir,USERS_FILE
async def ConnectToMQ(queue_name: str, rabbitmq_url="amqp://guest:guest@localhost/"):
    connection = await aio_pika.connect_robust(rabbitmq_url)
    channel = await connection.channel()
    queue = await channel.declare_queue(queue_name, durable=True)
    return connection, channel, queue
def InitMsgBroker():
    entity_name = "msgbroker"
    base_dir = Path("Entities") / entity_name
    base_dir.mkdir(parents=True, exist_ok=True)
    #CREATE THE KEY PAIR

    # generation of pub and pem key pair

    if (base_dir / "msgrsa_private.pem").exists() and (base_dir / "msgrsa_public.pem").exists():

        if (base_dir / "DictionaryOfUsers.txt").exists():
            print("Starting  the broker...")
        else:
            #just create the file to store the users
            areas = ["UserName", "myPK", "myQueue"]
            users_file = base_dir / "DictionaryOfUsers.txt"
            users_file.write_text(",".join(areas) + "\n")
            print(f"[DEBUG] User dictionary initialized at {users_file}")

    else:
        print("Waiting for creating first the broker")
        print("[DEBUG] Starting RSA key generation process")

        secret_code = "msgbroker"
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

        (base_dir / "msgrsa_key.bin").write_bytes(encrypted_RSA_key_pair)
        print(f"[DEBUG] Encrypted private key written to {base_dir / 'msgrsa_key.bin'}")
    

        # Export raw private & public keys
        new_RSA_private_key = new_RSA_key_pair.export_key()
        new_RSA_public_key = new_RSA_key_pair.publickey().export_key()

        # Write files
        (base_dir / "msgrsa_private.pem").write_bytes(new_RSA_private_key)
        print(f"[DEBUG] Private key written to {base_dir / 'msgrsa_private.pem'}")
    

        (base_dir / "msgrsa_public.pem").write_bytes(new_RSA_public_key)
        print(f"[DEBUG] Public key written to {base_dir / 'msgrsa_public.pem'}")


        #just create the file to store the users
        areas = ["UserName", "myPK", "myQueue"]
        users_file = base_dir / "DictionaryOfUsers.txt"
        users_file.write_text(",".join(areas) + "\n")
        print(f"[DEBUG] User dictionary initialized at {users_file}")
def VerifyNewUser(myName,myPk,myQueue):
    #config file
    base_dir, USERS_FILE = FileCredentials()

    #new user
    pk_str = base64.b64encode(myPk).decode("ascii") if isinstance(myPk, bytes) else myPk
    queue_str = myQueue.decode("utf-8") if isinstance(myQueue, bytes) else myQueue
    new_user=(myName,pk_str,queue_str)

    user=set()



    if myName and myPk and myQueue:
        with USERS_FILE.open("r") as f:
            next(f,None)
            for line in f:
                    username, pk, queue = line.strip().split(",")
                    user.add((username,pk,queue))
    if new_user in user:
        print("User already exists")
    else:
        print("User Verified.Create a new one...")
        with USERS_FILE.open("a") as f:
            f.write(f"{myName},{pk_str},{queue_str} \n")
        print("User succedfully added")
def CheckIfValid(decrypt_data):
    sender = decrypt_data["senderName"]
    receiver = decrypt_data["receiverName"]

    base_dir, USERS_FILE = FileCredentials()

    counter = 0

    with USERS_FILE.open("r") as f:
        next(f, None)
        for line in f:
            username, pk, queue = line.strip().split(",")
            if username == sender or username == receiver:
                counter += 1
    if counter == 2:
        return True
    else:

        return False
def FindUsersKey(receiver):
    base_dir, USERS_FILE = FileCredentials()
    with USERS_FILE.open("r") as f:
        next(f, None)
        for line in f:
            username, pk, queue = line.strip().split(",")
            if  username == receiver:
                return base64.b64decode(pk)

    print("User not found")
    return None
def FindUserQueue(user):
    base_dir, USERS_FILE = FileCredentials()
    with USERS_FILE.open("r") as f:
        next(f, None)
        for line in f:
            username, pk, queue = line.strip().split(",")
            if username == user:
                userqueue = queue.decode("utf-8") if isinstance(queue, bytes) else queue
                return userqueue

        print(f"[WARNING] User {user} not found in database.")

        return None
async def UserOK(user_credentials):
    username=user_credentials["Username"]
    password=user_credentials["Password"]
    base_dir, USERS_FILE = FileCredentials()
    user=False
    passw=False

    with USERS_FILE.open("r") as f:
        next(f, None)
        for line in f:
            name, pk, queue = line.strip().split(",")
            if name == username:
                user = True
                break
    if not user:
        print("Wrong username")

    with open(f"Entities/{username}/login_pass.txt", "r") as f:
        stored_hash = f.read().strip()

    try:
        ph.verify(stored_hash, password)
        print("Password Ok")
        passw= True
    except argon2.exceptions.VerificationError:
        print("Invalid Password")

    return user and passw


#helpers for sending to client
async def MessageToReceiver(channel,payload):
    receiver_name = payload["receiverName"]
    base_dir, USERS_FILE = FileCredentials()
    receiver_queue=FindUserQueue(receiver_name)
    await channel.declare_queue(receiver_queue, durable=True)

    message=payload["msgBody"]
    #message
    message_bytes = json.dumps(message).encode()

    await channel.default_exchange.publish(
        aio_pika.Message(
            body=message_bytes,
            delivery_mode=aio_pika.DeliveryMode.PERSISTENT
        ),
        routing_key=receiver_queue
    )
    print(f"[BROKER] Message relayed successfully to {receiver_name}")
async def SendToClientKey(receivers_key,payload_json):
    sender=payload_json["sender"]
    receiver=payload_json["target"]
    entity_name = sender
    base_dir = Path("Entities") / entity_name
    base_dir.mkdir(parents=True, exist_ok=True)

    file_path = base_dir / f"{receiver}_public.pem"

    file_path.write_bytes(receivers_key)
    print(f'The public key for {receiver} is written in the file {file_path}')
async def Exchange(inner_payload,channel):

    notification_body = {
        "from": inner_payload['UserName'],
        "content": inner_payload["notification msg"],
        "theme": inner_payload['theme']
    }
    theme = inner_payload['theme']

    comm_type = inner_payload['communication Type']

    if inner_payload.get("special") == "Even":
        exchange_name = "evenGroup"
        is_durable = False
    elif inner_payload.get("special") == "Odd":
        exchange_name = "oddGroup"
        is_durable = True
    else:
        exchange_name = f"{theme}_{comm_type}"
        is_durable = True if comm_type == "Persistant" else False

    if inner_payload.get("special") == "Odd" or inner_payload['communication Type'] == "Persistant":
        history_file = Path(f"Entities/msgbroker/history/{theme}_history.json")
        history_file.parent.mkdir(parents=True, exist_ok=True)

        with open(history_file, "a") as f:
            f.write(json.dumps(notification_body) + "\n")

    notification_exchange = await channel.declare_exchange(
        name=exchange_name,
        type=aio_pika.ExchangeType.FANOUT,
        durable=is_durable
    )
    delivery_mode = (
        aio_pika.DeliveryMode.PERSISTENT
        if inner_payload['communication Type'] == "Persistant"
        else aio_pika.DeliveryMode.NOT_PERSISTENT
    )
    await notification_exchange.publish(
            aio_pika.Message(
            body=json.dumps(notification_body).encode(),
            delivery_mode=delivery_mode,
            headers={"type": inner_payload['communication Type']}
        ),
        routing_key=""
    )


#broker functionality
async def broker_consumer():
    try:
        connection, channel, queue = await ConnectToMQ("registration_requests")
        print("[DEBUG] Broker listening for registration requests...")


        with open("Entities/msgbroker/msgrsa_private.pem", "rb") as f:
            broker_privkey = RSA.import_key(f.read(), passphrase="msgbroker")
        cipher_rsa = PKCS1_OAEP.new(broker_privkey)

        async with connection:
            async with queue.iterator() as queue_iter:
                async for message in queue_iter:
                        try:
                            payload_json = json.loads(message.body.decode("utf-8"))
                            if "key" in payload_json:
                                aes_key = cipher_rsa.decrypt(base64.b64decode(payload_json["key"]))
                                cipher_aes = AES.new(
                                    aes_key,
                                    AES.MODE_GCM,
                                    nonce=base64.b64decode(payload_json["nonce"])
                                )
                                decrypted_bytes = cipher_aes.decrypt_and_verify(
                                    base64.b64decode(payload_json["data"]),
                                    base64.b64decode(payload_json["tag"])
                                )
                                inner_payload = json.loads(decrypted_bytes.decode())


                            if payload_json["type"] == "Sinq up for new user":
                                print("Processing the data of the new user")

                                VerifyNewUser(
                                    inner_payload["myName"],
                                    base64.b64decode(inner_payload["myPK"]),
                                    inner_payload["myQueue"]
                                )
                                await message.ack()

                            elif payload_json["type"] == "MESSAGE_RELAY":
                                print("Processing the message validality...")
                                if CheckIfValid(inner_payload):
                                    print("The users are valid. The message is valid")
                                    await MessageToReceiver(channel, inner_payload)
                                    await message.ack()
                                else:
                                    print("The message is not valid. Maybe the receiver name is wrong")

                            elif payload_json["type"] == "Receiver's key":

                                 print("Checking request")
                                 receivers_key=FindUsersKey(inner_payload["target"])
                                 await SendToClientKey(receivers_key,inner_payload)
                                 await message.ack()
                            elif payload_json["type"] == "Login User":
                                print("Broker checks for Login")
                                if(await UserOK(inner_payload)):
                                    #show message queue inbox
                                    print("Successfuly Loged User")
                                    await message.ack()

                            elif payload_json["type"] == "Send Notification":
                                is_special = inner_payload.get("special")
                                theme = inner_payload["theme"].strip()
                                if not is_special:
                                    directory=Path(f"Entities/msgbroker/groups")
                                    if not directory.exists():
                                        directory.mkdir(parents=True, exist_ok=True)
                                    filepath=Path(f"Entities/msgbroker/groups/{theme}.txt")
                                    if not filepath.exists():
                                        description = inner_payload["description"]
                                        with open(filepath, "a") as f:
                                                f.write(f" #The user {inner_payload['UserName']} is cordinator \n")
                                                f.write(f"#The description of the theme is {description} \n")
                                                f.write(f"# User Subscribers \n")
                                                f.write(f"{inner_payload['UserName']} \n")
                                        print("Please Select: ", end="", flush=True)

                                await Exchange(inner_payload,channel)
                                print(f"[BROKER] Notification published to exchange: {inner_payload['theme']}")
                                await message.ack()





                            else:
                                print("not valid")

                        except Exception as e:
                            #await message.nack(requeue=True)
                            print(f"[ERROR] Failed to process function: {e}")

    except asyncio.CancelledError:
        print("[BROKER] Shutdown signal received. Closing connections...")
    except Exception as e:
        print(f"[BROKER] Unexpected error: {e}")
    finally:
        # Check if connection exists before closing
        if connection is not None and not connection.is_closed:
            print("[BROKER] Closing connection...")
            await connection.close()


#when running the file start or initialize the broker
async def main():
    print("[DEBUG] Starting SecureChat Broker...")
    InitMsgBroker()
    broker_task = asyncio.create_task(broker_consumer())

    try:
        await broker_task
    except (asyncio.CancelledError, KeyboardInterrupt):
        print("\n[DEBUG] Shutdown signal received...")
    except Exception as e:
        print(f"[ERROR] Broker crashed: {e}")
    finally:

        if not broker_task.done():
            broker_task.cancel()
            try:
                await broker_task
            except asyncio.CancelledError:
                pass
        print("[DEBUG] Broker shutdown complete.")


if __name__ == "__main__":
    asyncio.run(main())
from aiormq.tools import awaitable

import MSGBroker
import Client
import asyncio



def run_broker():
    asyncio.run(MSGBroker.broker_consumer())

def run_client():
    asyncio.run(Client.main_menu())

# --- Run menu + broker consumer concurrently ---
# create processes to start the app
async def main():
    print("[DEBUG] Starting SecureChat Client (TEST MODE)...")

    broker_task = asyncio.create_task(
        MSGBroker.broker_consumer(),
        name="broker_consumer"
    )
    menu_task = asyncio.create_task(
        Client.first_menu(),
        name="client_menu"
    )

    try:
        await menu_task  # wait for menu to finish
    except asyncio.CancelledError:
        pass

    print("[DEBUG] Main menu finished, shutting down broker...")
    broker_task.cancel()
    try:
        await broker_task
    except asyncio.CancelledError:
        print("[DEBUG] Broker cancelled")

if __name__ == "__main__":
    MSGBroker.InitMsgBroker()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    finally:
        # Cleanup tasks to prevent the "Task was destroyed" error on exit
        for task in Client.active_subscriptions:
            task.cancel()



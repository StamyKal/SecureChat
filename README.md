The Secure Chat is a app created as an exercise for Distributed Systems lessons. 
The main point is to make possible for the users to communicate via intermediate broker safely.
For secure communication the sender has to encrypt the message for the receiver with the recievers key and the encrypted message is encrypted again with the broker's key in order to test its validality and
eventually to send it.
It supports asyncronous persistent and syncronous transient communication based on which dashboard the user subscribed or the username itself.
Attention: To make it this work please start first the MSGBroker.py.

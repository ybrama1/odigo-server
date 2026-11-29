"""The built-in bot user: always online, answers every text message.

To change what it says (say, ask an AI), replace `answer`.
"""

BOT_ID = 99999  # below the first real user id, so it never clashes
BOT_NAME = "Odigo Bot"


def answer(text: str) -> str:
    """The bot's reply to a message `text`."""
    return "Hi! I am the Odigo bot. Nice to hear from you."

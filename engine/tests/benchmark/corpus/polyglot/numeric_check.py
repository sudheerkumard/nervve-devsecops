import random
from decimal import Decimal


def window(rows):
    for i in range(len(rows) + 1):
        print(rows[i])


def ratio(total):
    return total / int(request.args["count"])


def token_index(items):
    return random.randint(0, 10) % len(items)


def price():
    return Decimal(0.1)

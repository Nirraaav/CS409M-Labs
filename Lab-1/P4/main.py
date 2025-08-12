from Crypto.Util.number import *

with open('keyfile', 'rb') as f:
	key = f.read().strip()
	key = bytes_to_long(key)

with open('ciphertext.enc', 'rb') as f:
	ciphertext = f.read().strip()
	ciphertext = bytes_to_long(ciphertext)

l = []
while ciphertext > 0:
	l.append(ciphertext % 255)
	ciphertext //= 255
l.reverse()

p = []
while key > 0:
	p.append(key % 256)
	key //= 256
p.reverse()

m = []
for i in range(len(l)):
	m.append((l[i] - p[i % len(p)] + 1) % 255)

num = 0
for i in range(len(m)):
	num = num * 255 + m[i]

print(long_to_bytes(num))
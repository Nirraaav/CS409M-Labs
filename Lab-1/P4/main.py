with open('keyfile', 'rb') as f:
	key = f.read().strip()

with open('ciphertext.enc', 'rb') as f:
	ciphertext = f.read().strip()

# interpret ciphertext as a number from base 255 to base 256
ciphertext = int.from_bytes(ciphertext, byteorder='big')

l = []

while ciphertext > 0:
	l.append(ciphertext % 255)
	ciphertext //= 255
l.reverse()

key = int.from_bytes(key, byteorder='big')

p = []

while key > 0:
	p.append(key % 256 - 1)
	key //= 256

p.reverse()

# print(l)
# print(p)

m = []

for i in range(len(l)):
	m.append((l[i] - p[i % len(p)]) % 255)

print(m)

num = 0
for i in range(len(m)):
	num = num * 255 + m[i]

ans = []

while num > 0:
	ans.append(num % 256)
	num //= 256
ans.reverse()

print(ans)

print([chr(i) for i in ans])
print(''.join([chr(i) for i in ans]))
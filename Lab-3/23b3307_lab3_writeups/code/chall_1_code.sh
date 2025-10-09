#!/bin/bash

KEY=$(cat key.hex)
IV=$(cat iv.hex)

MAC1=$(openssl mac -in message.txt -digest sha256 -macopt hexkey:$KEY hmac)
MAC2=$(openssl mac -in message.txt -cipher aes-128-cbc -macopt hexkey:$KEY cmac)
MAC3=$(openssl mac -in message.txt -cipher aes-128-gcm -macopt hexkey:$KEY -macopt hexiv:$IV gmac)

echo "cs409m{${MAC1}_${MAC2}_${MAC3}}"

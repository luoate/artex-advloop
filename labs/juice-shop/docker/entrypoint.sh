#!/bin/sh
set -eu

cd /juice-shop
database_path="${JUICE_SHOP_DB:-/juice-shop/data/juiceshop.sqlite}"
if [ ! -f "$database_path" ]; then
  export JUICE_SHOP_RESET=1
else
  export JUICE_SHOP_RESET=0
fi

exec node -r /juice-shop/gt-prepend.js /juice-shop/build/app.js

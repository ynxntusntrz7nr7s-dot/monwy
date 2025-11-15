import http.server
import socketserver
import json
import os
import re
import hashlib
import random

PORT = 8000
BASE_DIR = os.path.dirname(__file__)
DATA_FILE = os.path.join(BASE_DIR, 'users.json')

class Handler(http.server.SimpleHTTPRequestHandler):
    def _json(self, obj, status=200):
        data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _bad(self, msg, code=400):
        self._json({'error': msg}, status=code)

    def _read_json(self):
        try:
            l = int(self.headers.get('Content-Length', '0'))
            raw = self.rfile.read(l) if l > 0 else b''
            return json.loads(raw.decode('utf-8')) if raw else {}
        except Exception:
            return {}

    def _load_users(self):
        if not os.path.exists(DATA_FILE):
            with open(DATA_FILE, 'w', encoding='utf-8') as f:
                json.dump([], f)
        with open(DATA_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)

    def _save_users(self, users):
        with open(DATA_FILE, 'w', encoding='utf-8') as f:
            json.dump(users, f, ensure_ascii=False, indent=2)

    def _gen_id(self, users):
        # Generate a unique 10-11 digit ID starting with '2'
        while True:
            length = 11 if random.random() < 0.5 else 10
            s = '2' + ''.join(str(random.randint(0, 9)) for _ in range(length - 1))
            if not any(u.get('id') == s for u in users):
                return s

    def do_POST(self):
        if self.path == '/api/signup':
            data = self._read_json()
            username = str(data.get('username', '')).strip()
            phone = str(data.get('phone', '')).strip()
            password = str(data.get('password', ''))
        
            if not re.fullmatch(r'[A-Za-z0-9]{3,20}', username):
                return self._bad('invalid_username')
            if not re.fullmatch(r'\d{7,15}', phone):
                return self._bad('invalid_phone')
            if not re.fullmatch(r'[A-Za-z0-9]{6,14}', password):
                return self._bad('weak_password')
        
            users = self._load_users()
            if any(u['username'].lower() == username.lower() for u in users):
                return self._bad('username_taken', 409)
            # Reject if phone exists as primary or withdraw phone
            if any(u.get('phone') == phone or u.get('withdraw_phone') == phone for u in users):
                return self._bad('phone_taken', 409)
        
            uid = self._gen_id(users)
            pwd_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()
            user = {'id': uid, 'username': username, 'phone': phone, 'password_hash': pwd_hash, 'balance': 0}
            users.append(user)
            self._save_users(users)
            return self._json({'id': uid, 'username': username, 'phone': phone, 'balance': 0}, status=201)

        elif self.path == '/api/login':
            data = self._read_json()
            username = str(data.get('username', '')).strip()
            phone = str(data.get('phone', '')).strip()
            password = str(data.get('password', ''))
            users = self._load_users()
            pwd_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()

            user = None
            if username:
                for u in users:
                    if u['username'].lower() == username.lower():
                        user = u
                        break
            elif phone:
                for u in users:
                    if u['phone'] == phone:
                        user = u
                        break
            else:
                return self._bad('missing_credentials')

            if not user:
                return self._bad('user_not_found', 404)
            if user['password_hash'] != pwd_hash:
                return self._bad('invalid_password', 401)

            return self._json({'id': user['id'], 'username': user['username'], 'phone': user['phone'], 'balance': user.get('balance', 0)})

        elif self.path == '/api/deposit':
            # Restrict direct deposits; use /api/admin/deposit
            return self._bad('forbidden', 403)

        elif self.path == '/api/admin/deposit':
            data = self._read_json()
            admin_user = str(data.get('admin_user', '')).strip()
            admin_password = str(data.get('admin_password', '')).strip()
            if not (admin_user == 'admin' and admin_password == '123456'):
                return self._bad('not_admin', 403)
            uid = str(data.get('id', '')).strip()
            try:
                amount = float(data.get('amount', 0))
            except Exception:
                amount = 0
            if not uid:
                return self._bad('invalid_id')
            if amount <= 0:
                return self._bad('invalid_amount')
            users = self._load_users()
            user = next((u for u in users if u.get('id') == uid), None)
            if not user:
                return self._bad('user_not_found', 404)
            user['balance'] = float(user.get('balance', 0)) + amount
            self._save_users(users)
            return self._json({'id': user['id'], 'username': user['username'], 'phone': user['phone'], 'withdraw_phone': user.get('withdraw_phone'), 'balance': user.get('balance', 0)})

        elif self.path == '/api/withdraw':
            data = self._read_json()
            uid = str(data.get('id', '')).strip()
            try:
                amount = float(data.get('amount', 0))
            except Exception:
                amount = 0
            phone = str(data.get('phone', '')).strip()
            if not uid:
                return self._bad('invalid_id')
            if amount <= 0:
                return self._bad('invalid_amount')
            users = self._load_users()
            user = next((u for u in users if u.get('id') == uid), None)
            if not user:
                return self._bad('user_not_found', 404)
            # Bind/validate withdraw phone
            wp = user.get('withdraw_phone')
            if wp:
                if phone and phone != wp:
                    return self._bad('phone_locked', 409)
            else:
                if not phone:
                    return self._bad('missing_withdraw_phone')
                if not re.fullmatch(r'\d{7,15}', phone):
                    return self._bad('invalid_phone')
                # Ensure global uniqueness across accounts (primary phone or withdraw phone)
                for u in users:
                    if u is user:
                        continue
                    if u.get('phone') == phone or u.get('withdraw_phone') == phone:
                        return self._bad('phone_assigned', 409)
                user['withdraw_phone'] = phone
            # Balance check and deduct
            bal = float(user.get('balance', 0))
            if bal < amount:
                return self._bad('insufficient_balance')
            user['balance'] = bal - amount
            self._save_users(users)
            return self._json({'id': user['id'], 'username': user['username'], 'phone': user['phone'], 'withdraw_phone': user.get('withdraw_phone'), 'balance': user.get('balance', 0)})

        elif self.path == '/api/bind_withdraw_phone':
            data = self._read_json()
            uid = str(data.get('id', '')).strip()
            phone = str(data.get('phone', '')).strip()
            if not uid:
                return self._bad('invalid_id')
            if not re.fullmatch(r'\d{7,15}', phone):
                return self._bad('invalid_phone')
            users = self._load_users()
            user = next((u for u in users if u.get('id') == uid), None)
            if not user:
                return self._bad('user_not_found', 404)
            wp = user.get('withdraw_phone')
            if wp:
                if wp == phone:
                    return self._json({'id': user['id'], 'username': user['username'], 'phone': user['phone'], 'withdraw_phone': wp, 'balance': user.get('balance', 0)})
                return self._bad('phone_locked', 409)
            # Ensure uniqueness across all users (primary or withdraw phone)
            for u in users:
                if u.get('phone') == phone or u.get('withdraw_phone') == phone:
                    return self._bad('phone_assigned', 409)
            user['withdraw_phone'] = phone
            self._save_users(users)
            return self._json({'id': user['id'], 'username': user['username'], 'phone': user['phone'], 'withdraw_phone': phone, 'balance': user.get('balance', 0)})

        else:
            return super().do_POST()

    def log_message(self, format, *args):
        return super().log_message(format, *args)

if __name__ == '__main__':
    os.chdir(BASE_DIR)
    with socketserver.TCPServer(('', PORT), Handler) as httpd:
        print(f"Server running at http://localhost:{PORT}/")
        httpd.serve_forever()
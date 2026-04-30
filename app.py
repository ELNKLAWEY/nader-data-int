import pyotp
import qrcode
import os
from flask import render_template, request, redirect
from flask import Flask, render_template, request, redirect
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from models import db, User

app = Flask(__name__)

# Database Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# JWT Secret Key
app.config['JWT_SECRET_KEY'] = 'super-secret-key'

# Initialize Extensions
db.init_app(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)


@app.route('/')
def home():
    return "Secure Authentication System is Running Successfully"


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        password = request.form.get('password')
        role = request.form.get('role')

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        import pyotp
        import qrcode
        import os

        secret = pyotp.random_base32()

        new_user = User(
            name=name,
            email=email,
            password=hashed_password,
            role=role,
            secret_2fa=secret
        )

        db.session.add(new_user)
        db.session.commit()

        totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
            name=email,
            issuer_name="SecureAuthSystem"
        )

        img = qrcode.make(totp_uri)

        if not os.path.exists("static"):
            os.makedirs("static")

        img.save("static/qrcode.png")

        return f'''
        <h2>Scan this QR Code using Google Authenticator</h2>

        <img src="/static/qrcode.png" width="300">

        <br><br>

        <h3>Secret Key: {secret}</h3>

        <br><br>

        <a href="/login">
            <button style="padding:10px 20px; font-size:18px;">
                Next → Login
            </button>
        </a>
        '''

    return render_template('register.html')
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        user = User.query.filter_by(email=email).first()

        if user and bcrypt.check_password_hash(user.password, password):
            return '''
<h2>Login Successful!</h2>

<a href="/verify-2fa">
    <button>Next → Verify 2FA</button>
</a>
'''

        return "Invalid Email or Password"

    return render_template('login.html')
from flask_jwt_extended import create_access_token
import pyotp

@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    if request.method == 'POST':
        email = request.form.get('email')
        code = request.form.get('code')

        user = User.query.filter_by(email=email).first()

        if user:
            totp = pyotp.TOTP(user.secret_2fa)

            if totp.verify(code):
                access_token = create_access_token(identity=user.email)

                if user.role == "Admin":
                    next_page = "/admin"

                elif user.role == "Manager":
                    next_page = "/manager"

                else:
                    next_page = "/user"

                return f'''
                <h2>2FA Successful!</h2>
                <p>Your JWT Token:</p>

                <textarea rows="8" cols="80">{access_token}</textarea>

                <br><br>

                <a href="{next_page}">
                    <button>Next → Dashboard</button>
                </a>
                '''

        return "Invalid 2FA Code"

    return render_template('verify_2fa.html')

@app.route('/protected')
@jwt_required()
def protected():
    current_user = get_jwt_identity()
    return f"Welcome {current_user}, this is a Protected Route!"


with app.app_context():
    db.create_all()


@app.route('/admin')
def admin_dashboard():
    return "Welcome Admin Dashboard"


@app.route('/manager')
def manager_dashboard():
    return "Welcome Manager Dashboard"


@app.route('/user')
def user_dashboard():
    return "Welcome User Dashboard"


@app.route('/dashboard')
def dashboard():
    return '''
    <h1>Welcome to Dashboard</h1>

    <a href="/admin"><button>Admin Page</button></a>
    <br><br>

    <a href="/manager"><button>Manager Page</button></a>
    <br><br>

    <a href="/user"><button>User Page</button></a>
    '''


if __name__ == "__main__":
    app.run(debug=True)
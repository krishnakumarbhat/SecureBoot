import pathlib
import sys

from flask import Blueprint, flash, render_template, request
from flask_login import current_user, login_required

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from digitalsignature import send_update  # noqa: E402

views = Blueprint('views', __name__)


@views.route('/', methods=['GET', 'POST'])
@login_required
def home():
    done = False
    if request.method == 'POST':
        try:
            ca = (request.form['ip_address'], int(request.form['port']))
            ecu = (request.form['ip_address1'], int(request.form['port1']))
            answer = send_update(request.files['file'].read(), int(request.form.get('version') or 1), ca, ecu)
            done = answer.startswith('installed')
            flash(f'ECU: {answer}', category='success' if done else 'error')
        except (OSError, ValueError, OverflowError) as problem:
            flash(f'The update was not sent: {problem}', category='error')
    return render_template("home.html", user=current_user, success=done)

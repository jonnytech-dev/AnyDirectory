"""
Route modules for the Overview, Directory, Integrations and Activity pages
(pages.py) and their JSON API (api.py). app.py calls register_all(app).
"""


def register_all(app):
    from . import api, pages
    app.register_blueprint(pages.bp)
    app.register_blueprint(api.bp)

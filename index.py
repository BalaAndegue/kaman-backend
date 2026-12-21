"""Point d'entrée de l'hébergement Vercel (voir kaman/hebergement.py)."""
from kaman.hebergement import creer_depuis_env

app = creer_depuis_env()

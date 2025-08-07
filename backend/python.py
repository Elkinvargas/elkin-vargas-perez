# main.py
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import mysql.connector
from mysql.connector import Error
import re
import bcrypt
from dotenv import load_dotenv
import os

# Crea una instancia de la aplicación FastAPI
app = FastAPI()
load_dotenv()

origins = [
   "http://127.0.0.1:5500","http://localhost:5500","http://127.0.0.1:8000", # Añade el nuevo puerto de FastAPI si lo cambias
   # Si vas a añadir más orígenes después de esta línea, la coma es obligatoria.
   # Si esta es la última línea antes del cierre del corcheche ']', la coma es opcional pero recomendada.
]

app.add_middleware(
   CORSMiddleware,
   allow_origins=origins,
   allow_credentials=True,
   allow_methods=["*"],
   allow_headers=["*"],
)

# Configuración de credenciales de base de datos


 #Obtener datos desde .env
load_dotenv()
host = os.getenv("DB_HOST")
port = os.getenv("DB_PORT","3306")
user = os.getenv("DB_USER")
password = os.getenv("DB_PASSWORD")
database = os.getenv("DB_NAME")


# Función para obtener conexión a la base de datos

def get_db_connection():
    try:
        conn = mysql.connector.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=database
        )
        return conn
    except Error as e:
        print(f"Error al conectar a MySQL: {e}")
        raise HTTPException(status_code=500, detail="No se pudo conectar a la base de datos")

# --- Rutas de FastAPI ---

def validar_contrasena(password: str):
    """
    Reglas:
    - mínimo 8 caracteres
    - al menos una mayúscula
    - al menos una minúscula
    - al menos un número
    - al menos un carácter especial
    """
    if len(password) < 8:
        return False, "La contraseña debe tener al menos 8 caracteres"
    if not re.search(r"[A-Z]", password):
        return False, "La contraseña debe tener al menos una letra mayúscula"
    if not re.search(r"[a-z]", password):
        return False, "La contraseña debe tener al menos una letra minúscula"
    if not re.search(r"[0-9]", password):
        return False, "La contraseña debe tener al menos un número"
    if not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?]", password):
        return False, "La contraseña debe tener al menos un carácter especial"
    return True, "OK"


@app.get("/")
async def read_root():
    return {"message": "¡Hola, mundo desde FastAPI!"}

@app.get("/items/{item_id}")
async def read_item(item_id: int):
    return {"item_id": item_id, "description": f"Este es el item número {item_id}"}

@app.get("/saludo/{nombre}")
async def decir_hola(nombre: str):
    return {"saludo": f"¡Hola, {nombre}!"}

# --- Configuración para la ruta POST /registre ---

class RegistroData(BaseModel):
    nombre_usuario: str
    email: str
    contrasena: str

@app.post("/register")
async def registre_usuario(data: RegistroData):
    conn = None
    try:
        # Validación básica de email
        if not re.match(r"[^@]+@[^@]+\.[^@]+", data.email):
            raise HTTPException(status_code=400, detail="Formato de email inválido")

        # Validar la contraseña con reglas seguras
        valida, mensaje = validar_contrasena(data.contrasena)
        if not valida:
            raise HTTPException(status_code=400, detail=mensaje)

        # Conectar a la base de datos
        conn = get_db_connection()
        cursor = conn.cursor()

        # Verificar si el usuario o email ya existen
        cursor.execute("SELECT COUNT(*) FROM usuarios WHERE nombre_usuario = %s OR email = %s",
                       (data.nombre_usuario, data.email))
        if cursor.fetchone()[0] > 0:
            raise HTTPException(status_code=409, detail="Nombre de usuario o email ya registrado")

        # Hashear la contraseña
        hashed_pw = bcrypt.hashpw(data.contrasena.encode('utf-8'), bcrypt.gensalt())

        # Insertar en la base de datos
        sql = """
            INSERT INTO usuarios (nombre_usuario, email, contrasena)
            VALUES (%s, %s, %s)
        """
        values = (data.nombre_usuario, data.email, hashed_pw)

        cursor.execute(sql, values)
        conn.commit()

        return {
            "mensaje": "Usuario registrado exitosamente",
            "usuario_registrado": {
                "nombre_usuario": data.nombre_usuario,
                "email": data.email
            }
        }

    except Error as e:
        print(f"Error en el registro: {e}")
        raise HTTPException(status_code=500, detail="Error interno al registrar usuario")

    finally:
        if conn and conn.is_connected():
            cursor.close()
            conn.close()

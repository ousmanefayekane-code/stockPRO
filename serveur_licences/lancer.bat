@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
    echo [ERREUR] Python 3 est introuvable dans le PATH.
    echo Installez Python 3.10 ou plus recent depuis https://www.python.org/downloads/
    pause
    exit /b 1
)
echo ============================================================
echo  Serveur de licences StockPro
echo ============================================================
echo.
echo La console d'administration va s'ouvrir dans votre navigateur :
echo   http://127.0.0.1:8765/
echo Identifiant par defaut : admin / admin (a changer dans Parametres)
echo.
echo Pour un acces depuis Internet (VPS, tunnel...), voir GUIDE_LICENCES.md.
echo Laissez cette fenetre ouverte tant que le serveur doit fonctionner.
echo.
python serveur.py --ouvrir %*
if errorlevel 1 pause
endlocal

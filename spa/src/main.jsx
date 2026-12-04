import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.css'
import { initKeycloak } from './keycloak'

initKeycloak()
  .then(() => createRoot(document.getElementById('root')).render(<App />))
  .catch((e) => { document.getElementById('root').textContent = `Помилка ініціалізації Keycloak: ${e}` })

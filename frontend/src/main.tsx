import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import App from './App'
import { DialogHost } from './lib/dialogs'
import './i18n'
import './index.css'
import { applyTheme } from './lib/theme'

applyTheme()

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, staleTime: 10_000 } },
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App />
        <DialogHost />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
)

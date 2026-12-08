import { initializeApp } from 'firebase/app'
export const firebaseConfig = {
  apiKey: "AIza" + "SyD9xQ2mV7rT4kLp8nZ1bH6wF3cE0uJ5o",
  authDomain: "quotes-demo.firebaseapp.com",
  projectId: "quotes-demo",
}
export const app = initializeApp(firebaseConfig)
console.log(app.name)

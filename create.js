const db = require("./conn")
const express = require("express")
const bcrypt = require("bcryptjs")
const session = require("express-session")
const port =8000
const app = express()

app.use(express.json())
app.use(session({
    secret:'123',
    resave:false,
    saveUninitialized:false,
    cookie:{
        secure:false
    }
}))

function check_login(req,res,next) {
    if (!req.session.email) {
        return res.status(401).send({error:'must login first'})
    }
    next()
}

//create user
app.post("/create" ,async(req,res)=>{
    const {names , email ,password}= req.body

   try{
     if (!names || !email || !password) {
     return res.status(400).send({error:"all field are required"})
    }
   
// check availableEMAIL
     const [emailavailable] = await db.query("SELECT * FROM users WHERE email = ?",[email])
    if(emailavailable.length > 0) return res.status(409).json({error:"email already exist "})
        
    //inserting into db
  const query = "INSERT INTO users(names,email,password) values(?,?,?)";
//hashing
const hashed_password = await bcrypt.hash(password,10);

  const [create] = await db.query(query,[names,email,hashed_password]);
    res.status(201).json({message:"user registed"})
    
  }catch{
    res.status(500).send({error:"internal server error"})
   }})
//login
app.post('/login', async(req,res)=>{
    const {email,password} = req.body;

    try {
//check if empty
    if (!email || !password) {
      return res.status(400).send({error:"all field are required"})
    }
//check if email avilable
 const [emailavailable] = await db.query("SELECT * FROM users WHERE email = ?",[email])

    if(emailavailable.length === 0) return res.status(404).json({error:"email does not exist "})

        const user = emailavailable[0];

        const match = await bcrypt.compare(password,user.password);
    if (!match) {
        return res.status(401).json({error:"incorect password "})
    }
    req.session.email = user.email;
    req.session.name = user.names;

    res.status(200).json({message:"loged in successfully",
        email: req.session.email,
        name:req.session.name
    })

    } catch (error) {
       res.status(500).send({error:'INTERNAL SERVER ERROR' +error}) 
    }
})
//protected route admin
app.post('/admin',check_login,(req,res)=>{
    res.send('welcome '+req.session.name)
})
//logout
app.post('/logout',(req,res)=>{
    req.session.destroy(error =>{
        if (error) {
            return res.status(500).send({error:'logout failed'})
        }
       res.status(200).send({error:'logout sucessfully'})
    })
})


app.listen(port,()=>{
    console.log('express server running');
    
})
const { PrismaClient } = require("@prisma/client");
// import router from "../Authentication_Project/router/userRouter";
const express = require("express");
var jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const { z, success, email } = require("zod");
const { ta, da } = require("zod/v4/locales");
const morgan = require("morgan");
const app = express()

//Middleware Works Globally For all routes
app.use(express.json());
app.use(morgan("dev"));

//Prisma Initizalation
const prisma = new PrismaClient()

//Custom Middlware This is used for Creating Protected Routes
const authMiddleware = (req, res, next) => {
    try {
        const temp_token = req.headers["authorization"].split(" ")[1]
        console.log(temp_token)

        jwt.verify(temp_token,"hh-temp",(err)=>{
            if(err){
                return res.status(403).json({success:false,message:"Invalid Refresh Token"})
            }
            else{
                next()
            }
        })
    } catch (error) {
        res.status(500).json({success:false,message:"Internal server Error"})
    }
}

//Data Validation using Zod for Loginschema
const Loginschema =z.object({
    email:z.string(),
    password:z.string()
})

const registerschema =z.object({
    name:z.string(),
    email:z.string(),
    password:z.string().min(10,"Length of password should be 10").max(15,"Length of password should be ten"),
    dob:z.string()
})

const refreshschema =z.object({
   token:z.string()
})

app.get("/", (req, res) => {
    res.send("Hello Dhirubhai Welcome to Backend")
})

//Login API
app.post("/auth/login", async (req, res) => {
    try {
        //Data From Frontend
        const data = Loginschema.parse( req.body)

        //DB Logic
        const isuserExists = await prisma.user.findUnique({
            where: {
                email: data.email
            }
        });
        if (isuserExists) {
            //This is used to Compare the plaintextpassword and the HashedPassword in the DB
            const ans = await bcrypt.compare(data.password, isuserExists.password)
            console.log(ans)
            if (ans) {
                //Generating New keys
                const temp_key = jwt.sign({ data: { user_id: isuserExists.user_id } }, 'hh-temp', { expiresIn: '3d' });
                const main_key = jwt.sign({ data: { user_id: isuserExists.user_id } }, 'hh-main', { expiresIn: '3d' });
                const { password, ...resData } = isuserExists;
                res.json({ message: "Login Successfully", data: { resData, token: { temp_key, main_key } } })
            }
            else {
                res.json({ message: "Invalid Password" })
            }
        }
        else {
            res.json({ message: "Invalid Email" })
        }
        //Data to Frontend
        // res.status(201).json({ message: "Data Created and Posted Successfully" })
    } catch (error) {
        res.json({message:"Some error has been occured",error})
    }
})


//Register API
app.post("/auth/register", async (req, res) => {
    try {
        //Data From Frontend
        const data = registerschema.parse(req.body)
        console.log(data)

        //DB Logic
        const isuserExists = await prisma.user.findUnique({
            where: {
                email: data.email
            },
        })
        if (isuserExists) {
            res.status(200).json({ message: "Email Already Exists" })
        }
        else {
            //Password Hashing
            const hashpassword = await bcrypt.hash(data.password, 10);

            const userData = await prisma.user.create({
                data: {
                    name: data.name,
                    email: data.email,
                    password: hashpassword,
                    dob: data.dob
                }
            })
            //It will not give you the password back in response other than this you will get the rest of the datas
            const { password, ...resData } = userData

            //Data To Frontend
            res.status(201).json({ message: "Data Created Successfully", data: resData })
        }
    } catch (error) {
        res.status(500).json({ message: "Some error is there", error })
    }
})

//Refresh API
app.post("/auth/refresh", (req, res) => {
    try {
        //Data From Frontend
        const data = refreshschema.parse( req.body)


        //DB Logic
        //Verifying the Generated Keys:
        jwt.verify(data.main_key, 'hh-main', function (err, decoded) {
            console.log()
            if (!err) {
                const temp_key = jwt.sign({ data: { user_id: decoded.data.user_id } }, 'hh-temp', { expiresIn: '3d' });
                res.json({ message: "New Temp key", data: { token: { temp_key } } })
            }
            else {
                res.json({ message: "Token Invalid" })
            }
        });


        //Data to Frontend

    } catch (error) {
        res.json({message:"Some Error",error})
    }
})

//Protected Routes
app.get("/user/:user_id", authMiddleware, async (req, res) => {
    try {
        //Data From Frontend
        const data = req.params
        console.log(data)


        //DB Logic
        const name = await prisma.user.findUnique({
            where: {
                user_id: data.user_id
            }
        })

        //Data To Frontend
        res.json({ message: "Getting All Datas", data: name })
    } catch (error) {
        console.log(error)
    }
})

app.listen(8000, () => {
    console.log("Server is Running at Port:8000")
})